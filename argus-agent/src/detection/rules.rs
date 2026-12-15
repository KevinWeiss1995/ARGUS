use argus_common::{AggregatedMetrics, Alert, AlertKind, Capability, HealthState};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// A detection rule evaluates aggregated metrics and optionally produces an alert.
///
/// Stateless rules implement `evaluate`. Stateful rules (with EWMA/trend tracking)
/// override `evaluate_mut` instead; the engine calls `evaluate_mut` when available.
pub trait DetectionRule: Send + Sync {
    fn name(&self) -> &str;
    fn evaluate(&self, metrics: &AggregatedMetrics) -> Option<Alert>;

    /// Stateful evaluation. Default delegates to `evaluate`.
    /// Override for rules that maintain internal state across windows.
    fn evaluate_mut(&mut self, metrics: &AggregatedMetrics) -> Option<Alert> {
        self.evaluate(metrics)
    }

    /// Capabilities this rule consults. Used by the fusion layer to scale
    /// the rule's severity contribution by data-quality coverage. An empty
    /// slice means the rule operates on host-level signals (IRQ, slab, NAPI)
    /// that have no dependency on RDMA capability availability.
    fn capabilities_consulted(&self) -> &[Capability] {
        &[]
    }
}

// ---------------------------------------------------------------------------
// Interrupt Affinity Skew: >threshold% on a single CPU
// ---------------------------------------------------------------------------

pub struct InterruptAffinitySkewRule {
    pub threshold_pct: f64,
    pub num_cpus: u32,
}

impl InterruptAffinitySkewRule {
    /// Compute the effective threshold, scaled by CPU count.
    /// On 2 CPUs: perfect = 50%, effective = max(70, 50+45) = 95%
    /// On 4 CPUs: perfect = 25%, effective = max(70, 25+45) = 70%
    /// On 8 CPUs: perfect = 12.5%, effective = max(70, 12.5+45) = 70%
    fn effective_threshold(&self) -> f64 {
        let perfect_share = 100.0 / f64::from(self.num_cpus.max(1));
        f64::max(self.threshold_pct, perfect_share + 45.0)
    }
}

impl Default for InterruptAffinitySkewRule {
    fn default() -> Self {
        Self {
            threshold_pct: 70.0,
            num_cpus: 4,
        }
    }
}

impl DetectionRule for InterruptAffinitySkewRule {
    fn name(&self) -> &'static str {
        "interrupt_affinity_skew"
    }

    fn evaluate(&self, metrics: &AggregatedMetrics) -> Option<Alert> {
        let dist = &metrics.interrupt_distribution;
        if dist.total_count < 10 {
            return None;
        }

        // On very small systems, require a meaningful sample count to avoid
        // spurious alerts from the first few windows of data.
        if self.num_cpus <= 2 && dist.total_count < 1000 {
            return None;
        }

        let dominant_pct = dist.dominant_cpu_pct();
        let effective = self.effective_threshold();

        if dominant_pct >= effective {
            Some(Alert {
                timestamp_ns: metrics.window_end_ns,
                kind: AlertKind::InterruptAffinitySkew {
                    dominant_cpu: dist.dominant_cpu().unwrap_or(0),
                    dominant_pct,
                },
                severity: if dominant_pct >= 90.0 {
                    HealthState::Critical
                } else {
                    HealthState::Degraded
                },
                message: format!(
                    "Interrupt affinity skew: CPU {} handling {dominant_pct:.1}% of interrupts",
                    dist.dominant_cpu().unwrap_or(0)
                ),
            })
        } else {
            None
        }
    }
}

// ---------------------------------------------------------------------------
// RDMA Latency Spike: current latency > baseline * spike_factor
// (mock/replay mode only — live eBPF cannot measure CQ latency)
// ---------------------------------------------------------------------------

pub struct RdmaLatencySpikeRule {
    pub spike_factor: f64,
    pub baseline_latency_ns: u64,
    pub min_completions: u64,
}

impl Default for RdmaLatencySpikeRule {
    fn default() -> Self {
        Self {
            spike_factor: 5.0,
            baseline_latency_ns: 2_000,
            min_completions: 10,
        }
    }
}

impl DetectionRule for RdmaLatencySpikeRule {
    fn name(&self) -> &'static str {
        "rdma_latency_spike"
    }
    fn capabilities_consulted(&self) -> &[Capability] {
        const C: &[Capability] = &[Capability::CompletionLatency];
        C
    }

    fn evaluate(&self, metrics: &AggregatedMetrics) -> Option<Alert> {
        let rdma = &metrics.rdma_metrics;
        if rdma.completion_count < self.min_completions {
            return None;
        }

        let avg_latency = rdma.avg_latency_ns();
        let threshold = (self.baseline_latency_ns as f64 * self.spike_factor) as u64;

        if avg_latency >= threshold {
            let ratio = avg_latency as f64 / self.baseline_latency_ns as f64;
            Some(Alert {
                timestamp_ns: metrics.window_end_ns,
                kind: AlertKind::RdmaLatencySpike {
                    current_latency_ns: avg_latency,
                    baseline_latency_ns: self.baseline_latency_ns,
                    ratio,
                },
                severity: if ratio >= 10.0 {
                    HealthState::Critical
                } else {
                    HealthState::Degraded
                },
                message: format!("RDMA latency spike: {avg_latency}ns ({ratio:.1}x baseline)"),
            })
        } else {
            None
        }
    }
}

// ---------------------------------------------------------------------------
// RDMA Link Degradation: state-machine based cable fault progression tracker
//
// Models the real failure sequence:
//   Nominal → ElevatedErrors → LinkRecovering → LinkDown
//
// Uses rate-based detection (errors/throughput) with EWMA baselines and
// configurable error budgets to eliminate false positives from noise.
//
// The per-window layers only see one window at a time, so a link that takes
// a few errors in every window stays under the budget and the EWMA adapts to
// it. A last layer therefore looks at persistence: hard errors in at least
// `sustained_min_windows` of the last `sustained_span_windows` windows raise
// DEGRADED, whatever the count. That layer never raises CRITICAL.
//
// The budget counts hard errors and receive errors (`port_rcv_errors`):
// both say the link itself is bad. Xmit discards and soft errors are
// congestion and retry signals; they are judged by rate only.
//
// A z-score has no scale of its own: after a clean history the second error
// ever reads as z > 6. The z-score layer therefore judges a signal only when
// it has more errors in the window than the budget, and its size alone gives
// CRITICAL only above ten times the budget.
//
// Counters also say nothing once a port is down: `link_downed` moves once
// and then every counter stands still. So the rule also reads the port
// states. A port counts as monitored once it has been seen ACTIVE; while a
// monitored port is not ACTIVE the rule raises DEGRADED, or CRITICAL when no
// monitored port is left ACTIVE. A port that has never been ACTIVE since the
// agent started (unused, unplugged) is ignored.
// ---------------------------------------------------------------------------

/// Internal state tracking cable health progression.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LinkHealthState {
    /// No significant errors — healthy link.
    Nominal,
    /// Error rates are elevated above baseline. Possible early degradation.
    ElevatedErrors,
    /// `link_error_recovery` is incrementing — active cable fault in progress.
    LinkRecovering,
    /// `link_downed` has fired — link is down.
    LinkDown,
}

pub struct RdmaLinkDegradationRule {
    rcv_error_rate: RollingStats,
    soft_error_rate: RollingStats,
    link_state: LinkHealthState,
    error_budget: u64,
    z_threshold: f64,
    elevated_windows: u32,
    absolute_error_rate_ceiling: f64,
    /// Cooldown windows remaining before `elevated_windows` can step down.
    cooldown_remaining: u32,
    /// How many clean windows to wait before each step-down.
    cooldown_windows: u32,
    /// One entry per recent window, newest last: did it have hard errors?
    /// Holds at most `sustained_span_windows` entries.
    recent_hard_error_windows: VecDeque<bool>,
    /// Length of the persistence look-back, in windows.
    sustained_span_windows: usize,
    /// Windows with hard errors, out of the span, that count as sustained.
    sustained_min_windows: usize,
    /// Ports seen ACTIVE at least once since start: device -> port numbers.
    ports_seen_active: BTreeMap<String, BTreeSet<u32>>,
}

impl RdmaLinkDegradationRule {
    #[must_use]
    pub const fn new(z_threshold: f64, error_budget: u64) -> Self {
        Self {
            rcv_error_rate: RollingStats::with_clamp(0.1, 3.0),
            soft_error_rate: RollingStats::with_clamp(0.1, 3.0),
            link_state: LinkHealthState::Nominal,
            error_budget,
            z_threshold,
            elevated_windows: 0,
            absolute_error_rate_ceiling: 0.05,
            cooldown_remaining: 0,
            cooldown_windows: 3,
            recent_hard_error_windows: VecDeque::new(),
            sustained_span_windows: 20,
            sustained_min_windows: 10,
            ports_seen_active: BTreeMap::new(),
        }
    }

    /// Alert while a port that has been ACTIVE before is not ACTIVE now.
    ///
    /// DEGRADED while at least one monitored port is still ACTIVE, CRITICAL
    /// when none is. Returns `None` when no port state was read.
    fn port_state_alert(&mut self, metrics: &AggregatedMetrics) -> Option<Alert> {
        let mut down = Vec::new();
        for p in &metrics.ib_port_states {
            let seen_active = self
                .ports_seen_active
                .get(p.device.as_str())
                .is_some_and(|ports| ports.contains(&p.port));
            if p.active {
                if !seen_active {
                    self.ports_seen_active
                        .entry(p.device.clone())
                        .or_default()
                        .insert(p.port);
                }
            } else if seen_active {
                down.push(p);
            }
        }
        if down.is_empty() {
            return None;
        }

        let monitored: usize = self.ports_seen_active.values().map(BTreeSet::len).sum();
        let severity = if down.len() >= monitored {
            HealthState::Critical
        } else {
            HealthState::Degraded
        };
        let names: Vec<String> = down
            .iter()
            .map(|p| format!("{} port {} ({})", p.device, p.port, p.state))
            .collect();
        let d = &metrics.ib_counter_deltas;
        Some(Alert {
            timestamp_ns: metrics.window_end_ns,
            kind: AlertKind::RdmaLinkDegradation {
                symbol_error_delta: d.symbol_error_delta,
                link_downed_delta: d.link_downed_delta,
                rcv_error_delta: d.port_rcv_errors_delta,
                xmit_discard_delta: d.port_xmit_discards_delta,
            },
            severity,
            message: format!(
                "Port not active: {}; {} of {monitored} monitored ports down",
                names.join(", "),
                down.len()
            ),
        })
    }

    /// Record whether this window had hard errors and return how many of the
    /// windows in the look-back span did.
    ///
    /// `link_downed` is left out: it has its own immediate CRITICAL path.
    fn record_hard_error_window(&mut self, d: &argus_common::IbCounterDeltas) -> usize {
        let had_hard_errors = d.symbol_error_delta > 0
            || d.local_link_integrity_errors_delta > 0
            || d.excessive_buffer_overrun_errors_delta > 0
            || d.port_rcv_remote_physical_errors_delta > 0;

        if self.recent_hard_error_windows.len() >= self.sustained_span_windows {
            self.recent_hard_error_windows.pop_front();
        }
        self.recent_hard_error_windows.push_back(had_hard_errors);

        self.recent_hard_error_windows
            .iter()
            .filter(|had| **had)
            .count()
    }
}

impl Default for RdmaLinkDegradationRule {
    fn default() -> Self {
        Self::new(3.0, 5)
    }
}

fn format_error_parts(d: &argus_common::IbCounterDeltas) -> String {
    let mut parts = Vec::new();
    if d.symbol_error_delta > 0 {
        parts.push(format!("sym+{}", d.symbol_error_delta));
    }
    if d.link_error_recovery_delta > 0 {
        parts.push(format!("recovery+{}", d.link_error_recovery_delta));
    }
    if d.link_downed_delta > 0 {
        parts.push(format!("link_down+{}", d.link_downed_delta));
    }
    if d.port_rcv_errors_delta > 0 {
        parts.push(format!("rcv_err+{}", d.port_rcv_errors_delta));
    }
    if d.port_xmit_discards_delta > 0 {
        parts.push(format!("xmit_disc+{}", d.port_xmit_discards_delta));
    }
    if d.port_rcv_remote_physical_errors_delta > 0 {
        parts.push(format!(
            "remote_phys+{}",
            d.port_rcv_remote_physical_errors_delta
        ));
    }
    if d.local_link_integrity_errors_delta > 0 {
        parts.push(format!(
            "link_integ+{}",
            d.local_link_integrity_errors_delta
        ));
    }
    if d.excessive_buffer_overrun_errors_delta > 0 {
        parts.push(format!(
            "buf_overrun+{}",
            d.excessive_buffer_overrun_errors_delta
        ));
    }
    parts.join(", ")
}

impl DetectionRule for RdmaLinkDegradationRule {
    fn name(&self) -> &'static str {
        "rdma_link_degradation"
    }
    fn capabilities_consulted(&self) -> &[Capability] {
        const C: &[Capability] = &[Capability::LinkErrors, Capability::RetransmitSignal];
        C
    }

    fn evaluate(&self, _metrics: &AggregatedMetrics) -> Option<Alert> {
        None
    }

    fn evaluate_mut(&mut self, metrics: &AggregatedMetrics) -> Option<Alert> {
        // Both run every window: each keeps state that must see every window.
        let port_alert = self.port_state_alert(metrics);
        let counter_alert = self.counter_alert(metrics);

        // One alert per rule. The port alert names the port and lasts as long
        // as the port is down, so it wins unless the counters say CRITICAL
        // and the port state only says DEGRADED.
        match (port_alert, counter_alert) {
            (Some(port), Some(counter)) => {
                if counter.severity == HealthState::Critical
                    && port.severity != HealthState::Critical
                {
                    Some(counter)
                } else {
                    Some(port)
                }
            }
            (port, counter) => port.or(counter),
        }
    }
}

impl RdmaLinkDegradationRule {
    /// The counter-based layers: link down and recovery events, error
    /// budget, rate ceiling, z-score and persistence.
    fn counter_alert(&mut self, metrics: &AggregatedMetrics) -> Option<Alert> {
        let d = &metrics.ib_counter_deltas;
        let ts = metrics.window_end_ns;

        // --- Compute per-signal error rates (normalized by throughput) ---
        // Symbol errors have no rate tracker: they are judged by the budget
        // and the persistence layer.
        let throughput = (d.throughput_bytes().max(d.throughput_pkts())).max(1) as f64;
        let rcv_count = d
            .port_rcv_errors_delta
            .saturating_add(d.port_xmit_discards_delta);
        let soft_count = d.total_soft_error_delta();
        let rcv_rate = rcv_count as f64 / throughput;
        let soft_rate = soft_count as f64 / throughput;

        let rcv_z = self.rcv_error_rate.z_score(rcv_rate);
        let soft_z = self.soft_error_rate.z_score(soft_rate);

        self.rcv_error_rate.push(rcv_rate);
        self.soft_error_rate.push(soft_rate);

        let warmed = self.rcv_error_rate.is_warmed_up();
        let error_summary = format_error_parts(d);

        // Recorded before any early return so every window is counted once.
        let hard_error_windows = self.record_hard_error_window(d);

        // --- Immediate: link_downed → LinkDown (always critical, no budget) ---
        if d.link_downed_delta > 0 {
            self.link_state = LinkHealthState::LinkDown;
            self.elevated_windows = 0;
            return Some(Alert {
                timestamp_ns: ts,
                kind: AlertKind::RdmaLinkDegradation {
                    symbol_error_delta: d.symbol_error_delta,
                    link_downed_delta: d.link_downed_delta,
                    rcv_error_delta: d.port_rcv_errors_delta,
                    xmit_discard_delta: d.port_xmit_discards_delta,
                },
                severity: HealthState::Critical,
                message: format!("LINK DOWN — replace cable. {error_summary}"),
            });
        }

        // --- link_error_recovery incrementing → LinkRecovering (critical) ---
        if d.link_error_recovery_delta > 0 {
            self.link_state = LinkHealthState::LinkRecovering;
            self.elevated_windows = 0;
            return Some(Alert {
                timestamp_ns: ts,
                kind: AlertKind::RdmaLinkDegradation {
                    symbol_error_delta: d.symbol_error_delta,
                    link_downed_delta: d.link_downed_delta,
                    rcv_error_delta: d.port_rcv_errors_delta,
                    xmit_discard_delta: d.port_xmit_discards_delta,
                },
                severity: HealthState::Critical,
                message: format!(
                    "Link recovery active (+{}) — cable fault in progress. {error_summary}",
                    d.link_error_recovery_delta
                ),
            });
        }

        // --- Excessive errors in a single window (above budget) ---
        // Hard errors plus receive errors. Without the receive errors a
        // first burst of them on a clean link was not seen at all: the
        // z-score below reads 0 against a history without variance.
        let budgeted = d
            .total_hard_error_delta()
            .saturating_add(d.port_rcv_errors_delta);
        if budgeted > self.error_budget {
            self.elevated_windows = (self.elevated_windows + 1).min(10);
            self.cooldown_remaining = self.cooldown_windows;
            self.link_state = LinkHealthState::ElevatedErrors;
            let severity = if budgeted > self.error_budget.saturating_mul(10) {
                HealthState::Critical
            } else {
                HealthState::Degraded
            };
            return Some(Alert {
                timestamp_ns: ts,
                kind: AlertKind::RdmaLinkDegradation {
                    symbol_error_delta: d.symbol_error_delta,
                    link_downed_delta: d.link_downed_delta,
                    rcv_error_delta: d.port_rcv_errors_delta,
                    xmit_discard_delta: d.port_xmit_discards_delta,
                },
                severity,
                message: format!(
                    "IB errors above budget ({budgeted} > {}): {error_summary}",
                    self.error_budget
                ),
            });
        }

        // --- Absolute error rate ceiling (layer 2: catches sustained degradation) ---
        // If the error-to-traffic ratio exceeds the ceiling, alert regardless of
        // EWMA state. This prevents the "boiling frog" scenario where the EWMA
        // adapts to elevated errors and stops flagging them.
        let total_errors = d.total_all_errors_delta();
        if total_errors > 0 && d.has_traffic() {
            let total_rate = total_errors as f64 / throughput;
            if total_rate >= self.absolute_error_rate_ceiling {
                self.elevated_windows = (self.elevated_windows + 1).min(10);
                self.cooldown_remaining = self.cooldown_windows;
                self.link_state = LinkHealthState::ElevatedErrors;
                let severity = if total_rate >= self.absolute_error_rate_ceiling * 3.0
                    || self.elevated_windows >= 3
                {
                    HealthState::Critical
                } else {
                    HealthState::Degraded
                };
                return Some(Alert {
                    timestamp_ns: ts,
                    kind: AlertKind::RdmaLinkDegradation {
                        symbol_error_delta: d.symbol_error_delta,
                        link_downed_delta: 0,
                        rcv_error_delta: d.port_rcv_errors_delta,
                        xmit_discard_delta: d.port_xmit_discards_delta,
                    },
                    severity,
                    message: format!(
                        "Error rate {:.1}% exceeds ceiling ({:.1}%): {error_summary} (elevated {}/window)",
                        total_rate * 100.0,
                        self.absolute_error_rate_ceiling * 100.0,
                        self.elevated_windows
                    ),
                });
            }
        }

        // --- Rate-based anomaly detection (layer 3: only after warmup) ---
        // A signal is judged only when it has more errors in this window than
        // the budget; see the note at the top of the rule.
        if warmed {
            let budget = self.error_budget;
            let rcv_z = if rcv_count > budget {
                rcv_z
            } else {
                f64::NEG_INFINITY
            };
            let soft_z = if soft_count > budget {
                soft_z
            } else {
                f64::NEG_INFINITY
            };
            let (max_z, count, signal) = if rcv_z >= soft_z {
                (rcv_z, rcv_count, "rcv_error")
            } else {
                (soft_z, soft_count, "soft_error")
            };

            if max_z >= self.z_threshold {
                self.elevated_windows = (self.elevated_windows + 1).min(10);
                self.cooldown_remaining = self.cooldown_windows;
                self.link_state = LinkHealthState::ElevatedErrors;

                let far_above_budget = count > budget.saturating_mul(10);
                let severity = if (max_z >= self.z_threshold * 2.0 && far_above_budget)
                    || self.elevated_windows >= 3
                {
                    HealthState::Critical
                } else {
                    HealthState::Degraded
                };

                let dominant = format!("{signal} rate (z={max_z:.1})");

                return Some(Alert {
                    timestamp_ns: ts,
                    kind: AlertKind::RdmaLinkDegradation {
                        symbol_error_delta: d.symbol_error_delta,
                        link_downed_delta: 0,
                        rcv_error_delta: d.port_rcv_errors_delta,
                        xmit_discard_delta: d.port_xmit_discards_delta,
                    },
                    severity,
                    message: format!(
                        "Error rate anomaly: {dominant}, {error_summary} (elevated {}/window)",
                        self.elevated_windows
                    ),
                });
            }
        }

        // --- No significant errors: trend toward nominal with cooldown ---
        if self.cooldown_remaining > 0 {
            self.cooldown_remaining -= 1;
        } else if self.elevated_windows > 0 {
            self.elevated_windows = self.elevated_windows.saturating_sub(1);
            if self.elevated_windows > 0 {
                self.cooldown_remaining = self.cooldown_windows;
            }
        }
        if self.elevated_windows == 0 {
            self.link_state = LinkHealthState::Nominal;
        }

        // --- Persistence (layer 4): low-level hard errors that keep coming ---
        // Reached only when no per-window layer fired. Does not touch
        // `elevated_windows`, so it cannot push the layers above to CRITICAL.
        if hard_error_windows >= self.sustained_min_windows {
            let this_window = if error_summary.is_empty() {
                "none this window"
            } else {
                error_summary.as_str()
            };
            return Some(Alert {
                timestamp_ns: ts,
                kind: AlertKind::RdmaLinkDegradation {
                    symbol_error_delta: d.symbol_error_delta,
                    link_downed_delta: 0,
                    rcv_error_delta: d.port_rcv_errors_delta,
                    xmit_discard_delta: d.port_xmit_discards_delta,
                },
                severity: HealthState::Degraded,
                message: format!(
                    "Sustained link errors: hard errors in {hard_error_windows} of the last {} windows ({this_window})",
                    self.recent_hard_error_windows.len()
                ),
            });
        }
        None
    }
}

// ---------------------------------------------------------------------------
// Slab Pressure Correlation: high slab alloc rate + IB error counters rising
// ---------------------------------------------------------------------------

pub struct SlabPressureRule {
    /// Minimum slab allocations in the window to consider.
    pub min_allocs: u64,
    /// Alloc rate threshold (allocs/window) above which pressure is suspected.
    pub alloc_rate_threshold: u64,
}

impl Default for SlabPressureRule {
    fn default() -> Self {
        Self {
            min_allocs: 100,
            alloc_rate_threshold: 5_000,
        }
    }
}

impl DetectionRule for SlabPressureRule {
    fn name(&self) -> &'static str {
        "slab_pressure_correlation"
    }

    fn evaluate(&self, metrics: &AggregatedMetrics) -> Option<Alert> {
        let slab = &metrics.slab_metrics;
        if slab.alloc_count < self.min_allocs {
            return None;
        }

        let d = &metrics.ib_counter_deltas;

        // Require HARD errors specifically — symbol, link_downed, integrity,
        // remote_physical, buffer_overrun, link_error_recovery. The
        // previous `total_error_delta() > 0` check accepted soft RoCE
        // errors and standard port_rcv/port_xmit_discards, both of which
        // can be transient under heavy workload without indicating real
        // memory-pressure-induced fabric problems. A single such soft
        // error coinciding with a slab alloc spike was enough to fire
        // CRITICAL — same false-positive shape we fixed in
        // ThroughputDropRule.
        let hard_errors = d.total_hard_error_delta() + d.link_error_recovery_delta;

        if slab.alloc_count >= self.alloc_rate_threshold && hard_errors > 0 {
            Some(Alert {
                timestamp_ns: metrics.window_end_ns,
                kind: AlertKind::SlabPressureCorrelation {
                    slab_alloc_rate: slab.alloc_count,
                    ib_error_delta: hard_errors,
                },
                // CRITICAL only if the hard-error count is itself significant.
                // 100 was the old cutoff against `total_error_delta` (which
                // included noise); keep the same threshold but against the
                // narrower hard-error count.
                severity: if hard_errors > 100 {
                    HealthState::Critical
                } else {
                    HealthState::Degraded
                },
                message: format!(
                    "Slab pressure correlated with IB hard errors: {} allocs/window, \
                     {} hard error(s) (symbol/link/integrity/recovery)",
                    slab.alloc_count, hard_errors
                ),
            })
        } else {
            None
        }
    }
}

// ---------------------------------------------------------------------------
// Predictive: Rising IB Error Trend
// Fires when IB error deltas have been monotonically increasing for N windows.
// ---------------------------------------------------------------------------

use super::rolling_stats::{RollingStats, TrendTracker};

pub struct RisingErrorTrendRule {
    pub min_consecutive_windows: u32,
    /// Floor on the current window's error count. A 1 → 2 → 3 monotonic
    /// rise satisfies the consecutive-windows criterion but is far below
    /// any actionable threshold — the rule used to fire DEGRADED on that
    /// because total > 0 was the only magnitude check. We now require
    /// the current window's error count to also exceed this floor,
    /// eliminating the noise-driven false positives.
    pub min_magnitude: u64,
    trend: TrendTracker,
}

impl RisingErrorTrendRule {
    #[must_use]
    pub const fn new(min_consecutive_windows: u32) -> Self {
        Self {
            min_consecutive_windows,
            min_magnitude: 10,
            trend: TrendTracker::new(),
        }
    }
}

impl Default for RisingErrorTrendRule {
    fn default() -> Self {
        Self::new(3)
    }
}

impl DetectionRule for RisingErrorTrendRule {
    fn name(&self) -> &'static str {
        "rising_error_trend"
    }
    fn capabilities_consulted(&self) -> &[Capability] {
        const C: &[Capability] = &[Capability::LinkErrors];
        C
    }

    fn evaluate(&self, _metrics: &AggregatedMetrics) -> Option<Alert> {
        None
    }

    fn evaluate_mut(&mut self, metrics: &AggregatedMetrics) -> Option<Alert> {
        let total = metrics.ib_counter_deltas.total_error_delta();
        let consecutive = self.trend.push(total as f64);

        // Magnitude gate: 1 → 2 → 3 satisfies consecutive but is noise.
        // Require both the trend AND a meaningful current count.
        if consecutive >= self.min_consecutive_windows && total >= self.min_magnitude {
            Some(Alert {
                timestamp_ns: metrics.window_end_ns,
                kind: AlertKind::RisingErrorTrend {
                    consecutive_windows: consecutive,
                    current_delta: total,
                },
                severity: if consecutive >= self.min_consecutive_windows * 2 {
                    HealthState::Critical
                } else {
                    HealthState::Degraded
                },
                message: format!(
                    "IB errors rising for {consecutive} consecutive windows (current delta: {total})"
                ),
            })
        } else {
            None
        }
    }
}

// ---------------------------------------------------------------------------
// Predictive: Latency Drift (slab alloc latency deviates from EWMA baseline)
// ---------------------------------------------------------------------------

pub struct LatencyDriftRule {
    pub z_threshold: f64,
    stats: RollingStats,
}

impl LatencyDriftRule {
    #[must_use]
    pub const fn new(z_threshold: f64) -> Self {
        Self {
            z_threshold,
            stats: RollingStats::new(0.1),
        }
    }
}

impl Default for LatencyDriftRule {
    fn default() -> Self {
        Self::new(3.0)
    }
}

impl DetectionRule for LatencyDriftRule {
    fn name(&self) -> &'static str {
        "latency_drift"
    }
    fn capabilities_consulted(&self) -> &[Capability] {
        const C: &[Capability] = &[Capability::CompletionLatency];
        C
    }

    fn evaluate(&self, _metrics: &AggregatedMetrics) -> Option<Alert> {
        None
    }

    fn evaluate_mut(&mut self, metrics: &AggregatedMetrics) -> Option<Alert> {
        let latency = metrics.slab_metrics.avg_latency_ns() as f64;
        let z = self.stats.z_score(latency);
        self.stats.push(latency);

        // Sub-microsecond slab latency is always noise — skip.
        if latency < 1000.0 {
            return None;
        }

        // Only alert when there's a correlated network signal. Slab latency
        // drift in isolation (no IB errors, no RDMA backlog, no CQ stalls) is
        // kernel noise, not a network problem.
        let has_network_signal = metrics.ib_counter_deltas.total_error_delta() > 0
            || metrics.ib_counter_deltas.total_soft_error_delta() > 0
            || metrics.rdma_metrics.error_count > 0
            || metrics.cq_jitter.stall_count > 0;

        if self.stats.is_warmed_up() && z.abs() >= self.z_threshold && has_network_signal {
            Some(Alert {
                timestamp_ns: metrics.window_end_ns,
                kind: AlertKind::LatencyDrift {
                    metric_name: "slab_avg_latency_ns".into(),
                    z_score: z,
                    current_value: latency,
                    ewma: self.stats.mean(),
                },
                // Slab latency alone caps at DEGRADED — it's a supporting
                // signal, never the sole driver of Critical.
                severity: HealthState::Degraded,
                message: format!(
                    "Slab latency drift: {latency:.0}ns (z={z:.1}, baseline={:.0}ns)",
                    self.stats.mean()
                ),
            })
        } else {
            None
        }
    }
}

// ---------------------------------------------------------------------------
// Predictive: Throughput Drop (port data counters declining significantly)
// ---------------------------------------------------------------------------

pub struct ThroughputDropRule {
    pub drop_threshold_pct: f64,
    stats: RollingStats,
}

impl ThroughputDropRule {
    #[must_use]
    pub const fn new(drop_threshold_pct: f64) -> Self {
        Self {
            drop_threshold_pct,
            // Floor clamp at 0.5: EWMA can't drop below 50% of initial throughput.
            // This prevents the baseline from adapting to degraded throughput,
            // keeping drops detectable even when sustained.
            stats: RollingStats::with_floor(0.1, 0.5),
        }
    }
}

impl Default for ThroughputDropRule {
    fn default() -> Self {
        Self::new(50.0)
    }
}

impl DetectionRule for ThroughputDropRule {
    fn name(&self) -> &'static str {
        "throughput_drop"
    }
    fn capabilities_consulted(&self) -> &[Capability] {
        const C: &[Capability] = &[Capability::Throughput];
        C
    }

    fn evaluate(&self, _metrics: &AggregatedMetrics) -> Option<Alert> {
        None
    }

    fn evaluate_mut(&mut self, metrics: &AggregatedMetrics) -> Option<Alert> {
        let d = &metrics.ib_counter_deltas;
        let throughput = if d.throughput_bytes() > 0 {
            d.throughput_bytes() as f64
        } else {
            d.throughput_pkts() as f64
        };
        let ewma = self.stats.mean();
        self.stats.push(throughput);

        if !self.stats.is_warmed_up() || ewma < 1.0 {
            return None;
        }

        let drop_pct = (1.0 - throughput / ewma) * 100.0;
        if drop_pct < self.drop_threshold_pct {
            return None;
        }

        // Corroboration check.
        //
        // Throughput drops in isolation are a notoriously high-false-positive
        // signal in production network monitoring (Mahimkar et al. SIGCOMM
        // 2009; Bertier et al. DSN 2002). On academic / shared HPC clusters
        // where most nodes are idle most of the time, "throughput went to 0"
        // is the *expected* state between jobs — not a node failure.
        //
        // We only fire when the drop coincides with at least one signal that
        // independently indicates real fabric/host impairment:
        //   - any hard IB error counter incremented this window
        //   - link_error_recovery_delta > 0 (cable-failure predictor)
        //   - link_downed_delta > 0 (link physically down)
        //   - CQ stalls observed (driver / NIC stuck)
        //   - port_xmit_wait_delta > 0 (credit stall / upstream congestion)
        //
        // Without any of these, the rule stays silent; other rules (link
        // degradation, rising error trend, CQ jitter, etc.) catch the
        // actual-impairment case independently.
        let has_corroborating_impairment = d.total_hard_error_delta() > 0
            || d.link_error_recovery_delta > 0
            || d.link_downed_delta > 0
            || d.port_xmit_wait_delta > 0
            || metrics.cq_jitter.stall_count > 0;

        if !has_corroborating_impairment {
            return None;
        }

        let severity = if drop_pct >= 80.0 {
            HealthState::Critical
        } else {
            HealthState::Degraded
        };

        Some(Alert {
            timestamp_ns: metrics.window_end_ns,
            kind: AlertKind::ThroughputDrop {
                current_throughput: throughput as u64,
                ewma_throughput: ewma,
                drop_pct,
            },
            severity,
            message: format!(
                "Throughput drop {drop_pct:.0}% below baseline ({throughput:.0} vs {ewma:.0}) \
                 corroborated by: {} hard error(s), {} link-recovery, {} link-down, \
                 {} xmit-wait, {} CQ stall(s)",
                d.total_hard_error_delta(),
                d.link_error_recovery_delta,
                d.link_downed_delta,
                d.port_xmit_wait_delta,
                metrics.cq_jitter.stall_count,
            ),
        })
    }
}

// ---------------------------------------------------------------------------
// CQ Jitter / Micro-Stall Detection
// Fires when CQ completions show >50us stalls, indicating silent degradation
// that traditional counter-based tools (UFM) completely miss.
// ---------------------------------------------------------------------------

pub struct CqJitterRule {
    p99_stats: RollingStats,
    z_threshold: f64,
    min_completions: u64,
}

impl CqJitterRule {
    #[must_use]
    pub const fn new(z_threshold: f64) -> Self {
        Self {
            p99_stats: RollingStats::with_clamp(0.1, 5.0),
            z_threshold,
            min_completions: 10,
        }
    }
}

impl Default for CqJitterRule {
    fn default() -> Self {
        Self::new(3.0)
    }
}

impl DetectionRule for CqJitterRule {
    fn name(&self) -> &'static str {
        "cq_jitter_stall"
    }
    fn capabilities_consulted(&self) -> &[Capability] {
        const C: &[Capability] = &[Capability::CompletionLatency];
        C
    }

    fn evaluate(&self, _metrics: &AggregatedMetrics) -> Option<Alert> {
        None
    }

    fn evaluate_mut(&mut self, metrics: &AggregatedMetrics) -> Option<Alert> {
        let cq = &metrics.cq_jitter;
        if cq.completion_count < self.min_completions {
            return None;
        }

        let p99 = cq.estimated_p99_ns();
        let z = self.p99_stats.z_score(p99);
        self.p99_stats.push(p99);

        // Immediate alert on any stalls (>50us completions)
        if cq.stall_count > 0 {
            let severity = if cq.stall_count > 10 || cq.max_latency_ns > 1_000_000 {
                HealthState::Critical
            } else {
                HealthState::Degraded
            };
            return Some(Alert {
                timestamp_ns: metrics.window_end_ns,
                kind: AlertKind::CqJitterStall {
                    stall_count: cq.stall_count,
                    max_latency_ns: cq.max_latency_ns,
                    p99_estimate_ns: p99,
                },
                severity,
                message: format!(
                    "CQ micro-stalls detected: {} stalls, max {:.0}us, p99≈{:.0}us",
                    cq.stall_count,
                    cq.max_latency_ns as f64 / 1000.0,
                    p99 / 1000.0,
                ),
            });
        }

        // p99 anomaly detection after warmup
        if self.p99_stats.is_warmed_up() && z >= self.z_threshold {
            return Some(Alert {
                timestamp_ns: metrics.window_end_ns,
                kind: AlertKind::CqJitterStall {
                    stall_count: 0,
                    max_latency_ns: cq.max_latency_ns,
                    p99_estimate_ns: p99,
                },
                severity: HealthState::Degraded,
                message: format!(
                    "CQ latency anomaly: p99≈{:.0}us (z={z:.1}, baseline≈{:.0}us)",
                    p99 / 1000.0,
                    self.p99_stats.mean() / 1000.0,
                ),
            });
        }

        None
    }
}

// ---------------------------------------------------------------------------
// Predictive: NAPI Saturation (work/poll approaching budget)
// ---------------------------------------------------------------------------

pub struct NapiSaturationRule {
    pub utilization_threshold_pct: f64,
    pub min_polls: u64,
}

impl Default for NapiSaturationRule {
    fn default() -> Self {
        Self {
            utilization_threshold_pct: 85.0,
            min_polls: 10,
        }
    }
}

impl DetectionRule for NapiSaturationRule {
    fn name(&self) -> &'static str {
        "napi_saturation"
    }

    fn evaluate(&self, metrics: &AggregatedMetrics) -> Option<Alert> {
        let net = &metrics.network_metrics;
        if net.napi_polls < self.min_polls || net.napi_total_budget == 0 {
            return None;
        }

        let avg_work = net.napi_total_work as f64 / net.napi_polls as f64;
        let avg_budget = net.napi_total_budget as f64 / net.napi_polls as f64;

        if avg_budget < 1.0 {
            return None;
        }

        let utilization = avg_work / avg_budget * 100.0;

        if utilization >= self.utilization_threshold_pct {
            Some(Alert {
                timestamp_ns: metrics.window_end_ns,
                kind: AlertKind::NapiSaturation {
                    avg_work_per_poll: avg_work,
                    avg_budget,
                    utilization_pct: utilization,
                },
                severity: if utilization >= 95.0 {
                    HealthState::Critical
                } else {
                    HealthState::Degraded
                },
                message: format!(
                    "NAPI saturation: {utilization:.0}% budget utilization ({avg_work:.0}/{avg_budget:.0} per poll)"
                ),
            })
        } else {
            None
        }
    }
}

// ---------------------------------------------------------------------------
// Congestion Spread / Victim Buffer Detection
// On lossless IB fabrics, a bad upstream link causes credit stalls that
// propagate to healthy nodes. Detects rising port_xmit_wait with no
// local errors — "this node is healthy but being starved by a neighbor".
// ---------------------------------------------------------------------------

pub struct CongestionSpreadRule {
    xmit_wait_stats: RollingStats,
    z_threshold: f64,
}

impl CongestionSpreadRule {
    #[must_use]
    pub const fn new(z_threshold: f64) -> Self {
        Self {
            xmit_wait_stats: RollingStats::with_clamp(0.1, 5.0),
            z_threshold,
        }
    }
}

impl Default for CongestionSpreadRule {
    fn default() -> Self {
        Self::new(3.0)
    }
}

impl DetectionRule for CongestionSpreadRule {
    fn name(&self) -> &'static str {
        "congestion_spread"
    }
    fn capabilities_consulted(&self) -> &[Capability] {
        const C: &[Capability] = &[Capability::PfcPause, Capability::CreditStall];
        C
    }

    fn evaluate(&self, _metrics: &AggregatedMetrics) -> Option<Alert> {
        None
    }

    fn evaluate_mut(&mut self, metrics: &AggregatedMetrics) -> Option<Alert> {
        let d = &metrics.ib_counter_deltas;
        let xmit_wait = d.port_xmit_wait_delta as f64;

        let z = self.xmit_wait_stats.z_score(xmit_wait);
        self.xmit_wait_stats.push(xmit_wait);

        if !self.xmit_wait_stats.is_warmed_up() || xmit_wait < 1.0 {
            return None;
        }

        // Only flag congestion spread if THIS port has no hard errors —
        // the problem is upstream, not local.
        let local_errors = d.total_hard_error_delta() + d.link_error_recovery_delta;
        if local_errors > 0 {
            return None;
        }

        if z >= self.z_threshold {
            let severity = if z >= self.z_threshold * 2.0 {
                HealthState::Critical
            } else {
                HealthState::Degraded
            };
            return Some(Alert {
                timestamp_ns: metrics.window_end_ns,
                kind: AlertKind::CongestionSpread {
                    xmit_wait_delta: d.port_xmit_wait_delta,
                },
                severity,
                message: format!(
                    "Credit stall detected — congestion spreading from upstream (xmit_wait +{}, z={z:.1})",
                    d.port_xmit_wait_delta
                ),
            });
        }

        None
    }
}

// ---------------------------------------------------------------------------
// PCIe Bottleneck Correlation
// If CQ jitter correlates with high slab pressure but NO IB errors,
// it's a PCIe-to-IB bottleneck, not a cable fault.
// ---------------------------------------------------------------------------

pub struct PcieBottleneckRule {
    pub min_stalls: u64,
    pub min_slab_allocs: u64,
}

impl Default for PcieBottleneckRule {
    fn default() -> Self {
        Self {
            min_stalls: 5,
            min_slab_allocs: 1000,
        }
    }
}

impl DetectionRule for PcieBottleneckRule {
    fn name(&self) -> &'static str {
        "pcie_bottleneck"
    }

    fn evaluate(&self, metrics: &AggregatedMetrics) -> Option<Alert> {
        let cq = &metrics.cq_jitter;
        let slab = &metrics.slab_metrics;
        let d = &metrics.ib_counter_deltas;

        if cq.stall_count < self.min_stalls {
            return None;
        }
        if slab.alloc_count < self.min_slab_allocs {
            return None;
        }
        // Key insight: CQ stalls + slab pressure WITHOUT IB errors = PCIe bottleneck
        if d.total_all_errors_delta() > 0 {
            return None;
        }

        Some(Alert {
            timestamp_ns: metrics.window_end_ns,
            kind: AlertKind::PcieBottleneck {
                cq_stalls: cq.stall_count,
                slab_pressure: slab.alloc_count,
                ib_errors: 0,
            },
            severity: HealthState::Degraded,
            message: format!(
                "PCIe bottleneck suspected: {} CQ stalls + {} slab allocs, no IB errors — not a cable fault",
                cq.stall_count, slab.alloc_count
            ),
        })
    }
}

// ---------------------------------------------------------------------------
// Predictive: Long-Window Slow Degradation
//
// The rules above are tuned for short-horizon signals: bursts, sustained
// elevations within minutes, monotonic rises across a handful of windows.
// They miss the dominant pre-failure pattern in HPC IB fabrics:
//
//   "1-2 symbol errors per window for 48 hours, then catastrophic
//    link_downed at hour 49."
//
// El-Sayed & Schroeder (DSN 2013, "Reading between the lines of failure
// logs") analyzed five years of supercomputer logs and found 60%+ of
// fabric failures had measurable counter-rate elevation 24-72 hours
// before the catastrophic event. Mellanox UFM's "Health Score" uses
// the same long-window pattern internally.
//
// This rule maintains a much longer rolling window (default 1 hour at
// 3-second sampling = 1200 samples) over the aggregate "slow signal"
// counters. It fires DEGRADED — not CRITICAL — because slow creep is
// a "schedule maintenance" condition, not "drain now." A real
// catastrophic event still has the other rules firing CRITICAL
// instantly.
//
// Memory cost: 1200 × 8 bytes = 9.6 KB per signal tracked. Negligible.
// ---------------------------------------------------------------------------

pub struct SlowDegradationRule {
    /// Rolling-window samples for the aggregate Mellanox slow-degradation
    /// signal (`local_ack_timeout` + `packet_seq_err` + `implied_nak_seq_err`
    /// + `roce_adp_retrans`). Each entry is one window's delta.
    mlx5_signal_history: std::collections::VecDeque<u64>,
    /// Rolling-window samples for `symbol_error_count` delta. Tracks the
    /// classic IB cable-degradation signal independently of mlx5
    /// hardware presence.
    symbol_error_history: std::collections::VecDeque<u64>,
    /// Max history length. Default 1200 samples ≈ 1 hour at 3s/window.
    pub max_history: usize,
    /// Minimum mean rate (events / window) over the rolling window to
    /// consider "elevated." Tuned to noise: 0.5 events/window means
    /// >=1 event per 2 windows on average. Higher than 0.5 catches real
    /// > drift while ignoring single-event noise.
    pub elevated_mean_threshold: f64,
    /// Minimum samples collected before the rule will fire. Default 60
    /// samples = ~3 minutes — short enough for fast-developing creep,
    /// long enough that the mean is statistically meaningful.
    pub min_samples_to_fire: usize,
    /// Cooldown windows between repeat fires of the same signal.
    pub cooldown_windows: u32,
    mlx5_cooldown_remaining: u32,
    symbol_cooldown_remaining: u32,
}

impl SlowDegradationRule {
    #[must_use]
    pub fn new(max_history: usize, elevated_mean_threshold: f64) -> Self {
        Self {
            mlx5_signal_history: std::collections::VecDeque::with_capacity(max_history),
            symbol_error_history: std::collections::VecDeque::with_capacity(max_history),
            max_history,
            elevated_mean_threshold,
            min_samples_to_fire: 60,
            cooldown_windows: 1200, // re-fire at most once per long-window
            mlx5_cooldown_remaining: 0,
            symbol_cooldown_remaining: 0,
        }
    }

    fn push_capped(buf: &mut std::collections::VecDeque<u64>, val: u64, cap: usize) {
        buf.push_back(val);
        while buf.len() > cap {
            buf.pop_front();
        }
    }

    fn mean(buf: &std::collections::VecDeque<u64>) -> f64 {
        if buf.is_empty() {
            return 0.0;
        }
        let sum: u64 = buf.iter().sum();
        sum as f64 / buf.len() as f64
    }
}

impl Default for SlowDegradationRule {
    fn default() -> Self {
        // 1200 samples × 3s/window = ~1 hour rolling window.
        // 0.5 events/window mean ≈ 1800 events/hour — well above any
        // realistic single-event noise floor on healthy hardware.
        Self::new(1200, 0.5)
    }
}

impl DetectionRule for SlowDegradationRule {
    fn name(&self) -> &'static str {
        "slow_degradation"
    }
    fn capabilities_consulted(&self) -> &[Capability] {
        const C: &[Capability] = &[Capability::LinkErrors];
        C
    }

    fn evaluate(&self, _metrics: &AggregatedMetrics) -> Option<Alert> {
        None
    }

    fn evaluate_mut(&mut self, metrics: &AggregatedMetrics) -> Option<Alert> {
        let d = &metrics.ib_counter_deltas;

        // Always push current sample, even if zero — the mean depends
        // on the full history.
        Self::push_capped(
            &mut self.mlx5_signal_history,
            d.mlx5_slow_degradation_signal(),
            self.max_history,
        );
        Self::push_capped(
            &mut self.symbol_error_history,
            d.symbol_error_delta,
            self.max_history,
        );

        // Decrement cooldown counters every window regardless of fire.
        self.mlx5_cooldown_remaining = self.mlx5_cooldown_remaining.saturating_sub(1);
        self.symbol_cooldown_remaining = self.symbol_cooldown_remaining.saturating_sub(1);

        // Don't evaluate until we have enough samples for the mean to
        // be meaningful.
        if self.mlx5_signal_history.len() < self.min_samples_to_fire {
            return None;
        }

        let mlx5_mean = Self::mean(&self.mlx5_signal_history);
        let symbol_mean = Self::mean(&self.symbol_error_history);

        // Check Mellanox slow signal first — most specific.
        if self.mlx5_cooldown_remaining == 0 && mlx5_mean >= self.elevated_mean_threshold {
            self.mlx5_cooldown_remaining = self.cooldown_windows;
            let sustained_windows = self.mlx5_signal_history.len() as u32;
            let sustained_seconds = u64::from(sustained_windows) * 3; // assumes ~3s window; metadata only
            return Some(Alert {
                timestamp_ns: metrics.window_end_ns,
                kind: AlertKind::SlowDegradation {
                    signal_name: "mlx5_slow_degradation_signal".into(),
                    sustained_rate: mlx5_mean,
                    sustained_windows,
                    sustained_seconds,
                },
                severity: HealthState::Degraded,
                message: format!(
                    "Slow degradation: Mellanox slow-signal aggregate \
                     averages {mlx5_mean:.2}/window over the last \
                     {sustained_windows} windows (~{} minutes). \
                     Cable, optic, or upstream path is degrading. \
                     Predicts catastrophic failure 24-72h from now per \
                     El-Sayed & Schroeder DSN 2013.",
                    sustained_seconds / 60
                ),
            });
        }

        // Symbol error creep — works on any IB hardware.
        if self.symbol_cooldown_remaining == 0 && symbol_mean >= self.elevated_mean_threshold {
            self.symbol_cooldown_remaining = self.cooldown_windows;
            let sustained_windows = self.symbol_error_history.len() as u32;
            let sustained_seconds = u64::from(sustained_windows) * 3;
            return Some(Alert {
                timestamp_ns: metrics.window_end_ns,
                kind: AlertKind::SlowDegradation {
                    signal_name: "symbol_error_count".into(),
                    sustained_rate: symbol_mean,
                    sustained_windows,
                    sustained_seconds,
                },
                severity: HealthState::Degraded,
                message: format!(
                    "Slow degradation: symbol_error_count averages \
                     {symbol_mean:.2}/window over the last \
                     {sustained_windows} windows (~{} minutes). \
                     Schedule cable / optic inspection.",
                    sustained_seconds / 60
                ),
            });
        }

        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use argus_common::{IbCounterDeltas, InterruptDistribution, RdmaMetrics, SlabMetrics};

    #[test]
    fn irq_skew_below_threshold() {
        let rule = InterruptAffinitySkewRule {
            threshold_pct: 70.0,
            num_cpus: 4,
        };
        let metrics = AggregatedMetrics {
            interrupt_distribution: InterruptDistribution {
                per_cpu_counts: vec![30, 25, 25, 20],
                total_count: 100,
            },
            ..Default::default()
        };
        assert!(rule.evaluate(&metrics).is_none());
    }

    #[test]
    fn irq_skew_above_threshold_degraded() {
        let rule = InterruptAffinitySkewRule {
            threshold_pct: 70.0,
            num_cpus: 4,
        };
        let metrics = AggregatedMetrics {
            interrupt_distribution: InterruptDistribution {
                per_cpu_counts: vec![75, 10, 10, 5],
                total_count: 100,
            },
            ..Default::default()
        };
        let alert = rule.evaluate(&metrics).unwrap();
        assert_eq!(alert.severity, HealthState::Degraded);
    }

    #[test]
    fn irq_skew_extreme_is_critical() {
        let rule = InterruptAffinitySkewRule {
            threshold_pct: 70.0,
            num_cpus: 4,
        };
        let metrics = AggregatedMetrics {
            interrupt_distribution: InterruptDistribution {
                per_cpu_counts: vec![95, 2, 2, 1],
                total_count: 100,
            },
            ..Default::default()
        };
        let alert = rule.evaluate(&metrics).unwrap();
        assert_eq!(alert.severity, HealthState::Critical);
    }

    #[test]
    fn irq_skew_needs_minimum_samples() {
        let rule = InterruptAffinitySkewRule {
            threshold_pct: 70.0,
            num_cpus: 4,
        };
        let metrics = AggregatedMetrics {
            interrupt_distribution: InterruptDistribution {
                per_cpu_counts: vec![5, 0, 0, 0],
                total_count: 5,
            },
            ..Default::default()
        };
        assert!(rule.evaluate(&metrics).is_none());
    }

    #[test]
    fn irq_skew_2cpu_relaxed_threshold() {
        let rule = InterruptAffinitySkewRule {
            threshold_pct: 70.0,
            num_cpus: 2,
        };
        // 90% on 2 CPUs: effective threshold = max(70, 50+45) = 95%, so no alert
        let metrics = AggregatedMetrics {
            interrupt_distribution: InterruptDistribution {
                per_cpu_counts: vec![9000, 1000],
                total_count: 10000,
            },
            ..Default::default()
        };
        assert!(
            rule.evaluate(&metrics).is_none(),
            "90% on 2 CPUs should NOT trigger (effective threshold ~95%)"
        );
    }

    #[test]
    fn irq_skew_2cpu_above_relaxed_threshold() {
        let rule = InterruptAffinitySkewRule {
            threshold_pct: 70.0,
            num_cpus: 2,
        };
        // 97% on 2 CPUs: above effective threshold of 95%
        let metrics = AggregatedMetrics {
            interrupt_distribution: InterruptDistribution {
                per_cpu_counts: vec![9700, 300],
                total_count: 10000,
            },
            ..Default::default()
        };
        let alert = rule.evaluate(&metrics).unwrap();
        assert_eq!(alert.severity, HealthState::Critical);
    }

    #[test]
    fn irq_skew_2cpu_low_sample_suppressed() {
        let rule = InterruptAffinitySkewRule {
            threshold_pct: 70.0,
            num_cpus: 2,
        };
        // 99% but only 500 samples on 2-CPU system — suppressed
        let metrics = AggregatedMetrics {
            interrupt_distribution: InterruptDistribution {
                per_cpu_counts: vec![495, 5],
                total_count: 500,
            },
            ..Default::default()
        };
        assert!(
            rule.evaluate(&metrics).is_none(),
            "low sample count on 2-CPU system should be suppressed"
        );
    }

    #[test]
    fn rdma_spike_below_threshold() {
        let rule = RdmaLatencySpikeRule::default();
        let metrics = AggregatedMetrics {
            rdma_metrics: RdmaMetrics {
                completion_count: 100,
                total_latency_ns: 200_000,
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(rule.evaluate(&metrics).is_none());
    }

    #[test]
    fn rdma_spike_above_threshold() {
        let rule = RdmaLatencySpikeRule::default();
        let metrics = AggregatedMetrics {
            rdma_metrics: RdmaMetrics {
                completion_count: 100,
                total_latency_ns: 1_500_000,
                ..Default::default()
            },
            ..Default::default()
        };
        let alert = rule.evaluate(&metrics).unwrap();
        assert_eq!(alert.severity, HealthState::Degraded);
        if let AlertKind::RdmaLatencySpike { ratio, .. } = alert.kind {
            assert!(ratio >= 5.0);
        } else {
            panic!("wrong alert kind");
        }
    }

    #[test]
    fn link_degradation_no_errors() {
        let mut rule = RdmaLinkDegradationRule::default();
        let metrics = AggregatedMetrics::default();
        assert!(rule.evaluate_mut(&metrics).is_none());
    }

    #[test]
    fn link_degradation_link_down_always_critical() {
        let mut rule = RdmaLinkDegradationRule::default();
        let metrics = AggregatedMetrics {
            ib_counter_deltas: IbCounterDeltas {
                link_downed_delta: 1,
                ..Default::default()
            },
            ..Default::default()
        };
        let alert = rule.evaluate_mut(&metrics).unwrap();
        assert_eq!(alert.severity, HealthState::Critical);
        assert!(alert.message.contains("LINK DOWN"));
    }

    #[test]
    fn link_degradation_recovery_is_critical() {
        let mut rule = RdmaLinkDegradationRule::default();
        let metrics = AggregatedMetrics {
            ib_counter_deltas: IbCounterDeltas {
                link_error_recovery_delta: 3,
                symbol_error_delta: 2,
                ..Default::default()
            },
            ..Default::default()
        };
        let alert = rule.evaluate_mut(&metrics).unwrap();
        assert_eq!(alert.severity, HealthState::Critical);
        assert!(alert.message.contains("recovery"));
    }

    #[test]
    fn link_degradation_hard_errors_within_budget_silent() {
        let mut rule = RdmaLinkDegradationRule::new(3.0, 5);
        let metrics = AggregatedMetrics {
            ib_counter_deltas: IbCounterDeltas {
                symbol_error_delta: 3,
                ..Default::default()
            },
            ..Default::default()
        };
        // 3 symbol errors is within budget of 5 — should NOT alert
        assert!(
            rule.evaluate_mut(&metrics).is_none(),
            "errors within budget should be silent"
        );
    }

    #[test]
    fn link_degradation_hard_errors_above_budget_alert() {
        let mut rule = RdmaLinkDegradationRule::new(3.0, 5);
        let metrics = AggregatedMetrics {
            ib_counter_deltas: IbCounterDeltas {
                symbol_error_delta: 10,
                ..Default::default()
            },
            ..Default::default()
        };
        let alert = rule.evaluate_mut(&metrics).unwrap();
        assert_eq!(alert.severity, HealthState::Degraded);
        assert!(alert.message.contains("above budget"));
    }

    #[test]
    fn link_degradation_massive_hard_errors_critical() {
        let mut rule = RdmaLinkDegradationRule::new(3.0, 5);
        let metrics = AggregatedMetrics {
            ib_counter_deltas: IbCounterDeltas {
                symbol_error_delta: 100,
                ..Default::default()
            },
            ..Default::default()
        };
        let alert = rule.evaluate_mut(&metrics).unwrap();
        assert_eq!(alert.severity, HealthState::Critical);
    }

    #[test]
    fn link_degradation_rxe_soft_errors_no_alert_during_warmup() {
        let mut rule = RdmaLinkDegradationRule::default();
        for _ in 0..4 {
            let metrics = AggregatedMetrics {
                ib_counter_deltas: IbCounterDeltas {
                    rxe_duplicate_request_delta: 100,
                    rxe_seq_error_delta: 50,
                    hw_rcv_pkts_delta: 100_000,
                    hw_xmit_pkts_delta: 100_000,
                    ..Default::default()
                },
                ..Default::default()
            };
            assert!(
                rule.evaluate_mut(&metrics).is_none(),
                "should not alert during warmup"
            );
        }
    }

    #[test]
    fn link_degradation_rxe_steady_soft_errors_no_alert() {
        let mut rule = RdmaLinkDegradationRule::default();
        for _ in 0..15 {
            let metrics = AggregatedMetrics {
                ib_counter_deltas: IbCounterDeltas {
                    rxe_duplicate_request_delta: 100,
                    rxe_seq_error_delta: 50,
                    hw_rcv_pkts_delta: 100_000,
                    hw_xmit_pkts_delta: 100_000,
                    ..Default::default()
                },
                ..Default::default()
            };
            assert!(
                rule.evaluate_mut(&metrics).is_none(),
                "steady soft error rate should never alert"
            );
        }
    }

    #[test]
    fn link_degradation_rate_anomaly_after_warmup() {
        let mut rule = RdmaLinkDegradationRule::new(3.0, 5);
        // Warm up with low error rates
        for _ in 0..10 {
            let metrics = AggregatedMetrics {
                ib_counter_deltas: IbCounterDeltas {
                    symbol_error_delta: 1,
                    port_rcv_data_delta: 1_000_000,
                    port_xmit_data_delta: 1_000_000,
                    ..Default::default()
                },
                ..Default::default()
            };
            rule.evaluate_mut(&metrics);
        }
        // Spike: 500x the normal symbol error rate
        let spike = AggregatedMetrics {
            ib_counter_deltas: IbCounterDeltas {
                symbol_error_delta: 500,
                port_rcv_data_delta: 1_000_000,
                port_xmit_data_delta: 1_000_000,
                ..Default::default()
            },
            ..Default::default()
        };
        // 500 > budget(5) — should fire on the budget check
        let alert = rule.evaluate_mut(&spike).unwrap();
        assert!(alert.severity == HealthState::Degraded || alert.severity == HealthState::Critical);
    }

    #[test]
    fn link_degradation_cable_failure_sequence() {
        let mut rule = RdmaLinkDegradationRule::new(3.0, 5);
        // Step 1: elevated symbol errors
        let m1 = AggregatedMetrics {
            ib_counter_deltas: IbCounterDeltas {
                symbol_error_delta: 20,
                ..Default::default()
            },
            ..Default::default()
        };
        let a1 = rule.evaluate_mut(&m1).unwrap();
        assert_eq!(a1.severity, HealthState::Degraded);

        // Step 2: link_error_recovery fires
        let m2 = AggregatedMetrics {
            ib_counter_deltas: IbCounterDeltas {
                link_error_recovery_delta: 2,
                symbol_error_delta: 15,
                ..Default::default()
            },
            ..Default::default()
        };
        let a2 = rule.evaluate_mut(&m2).unwrap();
        assert_eq!(a2.severity, HealthState::Critical);
        assert!(a2.message.contains("recovery"));

        // Step 3: link_downed
        let m3 = AggregatedMetrics {
            ib_counter_deltas: IbCounterDeltas {
                link_downed_delta: 1,
                ..Default::default()
            },
            ..Default::default()
        };
        let a3 = rule.evaluate_mut(&m3).unwrap();
        assert_eq!(a3.severity, HealthState::Critical);
        assert!(a3.message.contains("LINK DOWN"));
    }

    #[test]
    fn link_degradation_returns_to_nominal() {
        let mut rule = RdmaLinkDegradationRule::new(3.0, 5);
        // Fire an alert
        let bad = AggregatedMetrics {
            ib_counter_deltas: IbCounterDeltas {
                symbol_error_delta: 20,
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(rule.evaluate_mut(&bad).is_some());

        // Several clean windows should return to nominal (elevated_windows drains)
        for _ in 0..5 {
            let clean = AggregatedMetrics::default();
            rule.evaluate_mut(&clean);
        }
        let clean = AggregatedMetrics::default();
        assert!(rule.evaluate_mut(&clean).is_none());
    }

    #[test]
    fn link_degradation_absolute_ceiling_catches_sustained_errors() {
        let mut rule = RdmaLinkDegradationRule::new(3.0, 5);
        // Warm up with low soft error rate (0.075% = 150/200K)
        for _ in 0..10 {
            let metrics = AggregatedMetrics {
                ib_counter_deltas: IbCounterDeltas {
                    rxe_duplicate_request_delta: 100,
                    rxe_seq_error_delta: 50,
                    hw_rcv_pkts_delta: 100_000,
                    hw_xmit_pkts_delta: 100_000,
                    ..Default::default()
                },
                ..Default::default()
            };
            rule.evaluate_mut(&metrics);
        }

        // Now inject sustained 20% error rate (40K errors / 200K pkts).
        // The EWMA z-score alone would eventually adapt and stop alerting.
        // The absolute ceiling (5%) should catch this every window.
        for i in 0..20 {
            let metrics = AggregatedMetrics {
                ib_counter_deltas: IbCounterDeltas {
                    rxe_duplicate_request_delta: 20_000,
                    rxe_seq_error_delta: 20_000,
                    hw_rcv_pkts_delta: 100_000,
                    hw_xmit_pkts_delta: 100_000,
                    ..Default::default()
                },
                ..Default::default()
            };
            let result = rule.evaluate_mut(&metrics);
            assert!(
                result.is_some(),
                "window {i}: 20% error rate should always alert (absolute ceiling)"
            );
        }
    }

    #[test]
    fn link_degradation_ewma_clamped_keeps_detecting() {
        let mut rule = RdmaLinkDegradationRule::new(3.0, 5);
        // Warm up
        for _ in 0..10 {
            let metrics = AggregatedMetrics {
                ib_counter_deltas: IbCounterDeltas {
                    symbol_error_delta: 1,
                    port_rcv_data_delta: 1_000_000,
                    port_xmit_data_delta: 1_000_000,
                    ..Default::default()
                },
                ..Default::default()
            };
            rule.evaluate_mut(&metrics);
        }

        // Sustained elevated errors (above budget). Because the EWMA is clamped,
        // the z-score should remain high even after many windows.
        let mut alert_count = 0;
        for _ in 0..30 {
            let metrics = AggregatedMetrics {
                ib_counter_deltas: IbCounterDeltas {
                    symbol_error_delta: 100,
                    port_rcv_data_delta: 1_000_000,
                    port_xmit_data_delta: 1_000_000,
                    ..Default::default()
                },
                ..Default::default()
            };
            if rule.evaluate_mut(&metrics).is_some() {
                alert_count += 1;
            }
        }
        assert!(
            alert_count >= 25,
            "clamped EWMA should keep alerting on sustained errors, got {alert_count}/30"
        );
    }

    #[test]
    fn slab_pressure_no_correlation() {
        let rule = SlabPressureRule::default();
        let metrics = AggregatedMetrics {
            slab_metrics: SlabMetrics {
                alloc_count: 10_000,
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(
            rule.evaluate(&metrics).is_none(),
            "high allocs alone without IB errors should not trigger"
        );
    }

    #[test]
    fn slab_pressure_with_ib_errors() {
        let rule = SlabPressureRule::default();
        let metrics = AggregatedMetrics {
            slab_metrics: SlabMetrics {
                alloc_count: 10_000,
                ..Default::default()
            },
            ib_counter_deltas: IbCounterDeltas {
                symbol_error_delta: 3,
                ..Default::default()
            },
            ..Default::default()
        };
        let alert = rule.evaluate(&metrics).unwrap();
        assert_eq!(alert.severity, HealthState::Degraded);
    }

    // --- Link degradation: persistence layer ---

    /// One window on a busy link (1 GB received) with `symbol_errors`.
    fn link_window(symbol_errors: u64) -> AggregatedMetrics {
        AggregatedMetrics {
            ib_counter_deltas: IbCounterDeltas {
                symbol_error_delta: symbol_errors,
                port_rcv_data_delta: 250_000_000,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    fn is_sustained_alert(alert: Option<&Alert>) -> bool {
        alert.is_some_and(|a| a.message.starts_with("Sustained link errors"))
    }

    /// Rule that has already seen 20 clean windows on a busy link.
    fn warmed_link_rule() -> RdmaLinkDegradationRule {
        let mut rule = RdmaLinkDegradationRule::default();
        for _ in 0..20 {
            assert!(rule.evaluate_mut(&link_window(0)).is_none());
        }
        rule
    }

    #[test]
    fn link_degradation_counts_error_windows_in_span() {
        let mut rule = RdmaLinkDegradationRule::default();
        let errors = IbCounterDeltas {
            symbol_error_delta: 1,
            ..Default::default()
        };
        let clean = IbCounterDeltas::default();

        // The count grows one per error window and stops at the span.
        for n in 1..=25usize {
            assert_eq!(rule.record_hard_error_window(&errors), n.min(20));
        }
        // Clean windows push the error windows out one at a time.
        for n in 1..=25usize {
            assert_eq!(
                rule.record_hard_error_window(&clean),
                20usize.saturating_sub(n)
            );
        }
    }

    #[test]
    fn link_degradation_error_window_means_any_hard_counter_but_not_link_down() {
        let hard = [
            IbCounterDeltas {
                symbol_error_delta: 1,
                ..Default::default()
            },
            IbCounterDeltas {
                local_link_integrity_errors_delta: 1,
                ..Default::default()
            },
            IbCounterDeltas {
                excessive_buffer_overrun_errors_delta: 1,
                ..Default::default()
            },
            IbCounterDeltas {
                port_rcv_remote_physical_errors_delta: 1,
                ..Default::default()
            },
        ];
        for d in &hard {
            let mut rule = RdmaLinkDegradationRule::default();
            assert_eq!(rule.record_hard_error_window(d), 1, "{d:?}");
        }

        // Not hard errors for this purpose: congestion counters, rxe soft
        // errors, and link_downed (which has its own CRITICAL path).
        let not_counted = [
            IbCounterDeltas {
                port_rcv_errors_delta: 9,
                port_xmit_discards_delta: 9,
                port_xmit_wait_delta: 9,
                ..Default::default()
            },
            IbCounterDeltas {
                rxe_seq_error_delta: 9,
                rxe_retry_exceeded_delta: 9,
                ..Default::default()
            },
            IbCounterDeltas {
                link_downed_delta: 1,
                ..Default::default()
            },
        ];
        for d in &not_counted {
            let mut rule = RdmaLinkDegradationRule::default();
            assert_eq!(rule.record_hard_error_window(d), 0, "{d:?}");
        }
    }

    #[test]
    fn link_degradation_sustained_errors_within_budget_stay_degraded() {
        // 5 symbol errors per window is inside the per-window budget of 5.
        let mut rule = warmed_link_rule();
        for w in 0..300 {
            let alert = rule.evaluate_mut(&link_window(5));
            if w >= 9 {
                // From the 10th error window on there is always an alert.
                assert!(alert.is_some(), "window {w}: sustained errors went silent");
            }
            if w >= 20 {
                // Once the per-window layers have settled, it is the
                // persistence layer, and it is DEGRADED, never CRITICAL.
                assert!(is_sustained_alert(alert.as_ref()), "window {w}: {alert:?}");
                assert_eq!(alert.unwrap().severity, HealthState::Degraded, "window {w}");
            }
        }
    }

    #[test]
    fn link_degradation_errors_every_other_window_are_sustained() {
        let mut rule = warmed_link_rule();
        for w in 0..200u64 {
            let alert = rule.evaluate_mut(&link_window(u64::from(w % 2 == 0)));
            if w >= 40 {
                // 10 of every 20 windows have errors. The alert holds in the
                // clean windows in between as well.
                assert!(is_sustained_alert(alert.as_ref()), "window {w}: {alert:?}");
                assert_eq!(alert.unwrap().severity, HealthState::Degraded, "window {w}");
            }
        }
    }

    #[test]
    fn link_degradation_errors_every_third_window_are_not_sustained() {
        // At most 7 of any 20 windows have errors: below the 10 needed.
        let mut rule = warmed_link_rule();
        for w in 0..200u64 {
            let alert = rule.evaluate_mut(&link_window(u64::from(w % 3 == 0)));
            assert!(!is_sustained_alert(alert.as_ref()), "window {w}: {alert:?}");
        }
    }

    #[test]
    fn link_degradation_short_burst_is_not_sustained() {
        // 9 error windows in a row, then clean: one short of sustained.
        let mut rule = warmed_link_rule();
        for w in 0..60u64 {
            let alert = rule.evaluate_mut(&link_window(u64::from(w < 9)));
            assert!(!is_sustained_alert(alert.as_ref()), "window {w}: {alert:?}");
        }
    }

    #[test]
    fn link_degradation_sustained_alert_ends_after_errors_stop() {
        let mut rule = warmed_link_rule();
        for _ in 0..30 {
            rule.evaluate_mut(&link_window(5));
        }
        // 20 of 20 windows had errors. Each clean window pushes one out; the
        // alert holds while at least 10 remain, then stops.
        for clean in 1..=40 {
            let alert = rule.evaluate_mut(&link_window(0));
            if clean <= 10 {
                assert!(
                    is_sustained_alert(alert.as_ref()),
                    "clean window {clean}: {alert:?}"
                );
            } else {
                assert!(alert.is_none(), "clean window {clean}: {alert:?}");
            }
        }
    }

    // --- Link degradation: port state layer ---

    fn port_state(device: &str, port: u32, active: bool) -> argus_common::IbPortState {
        argus_common::IbPortState {
            device: device.into(),
            port,
            active,
            state: if active { "4: ACTIVE" } else { "1: DOWN" }.into(),
        }
    }

    /// An idle window (no counter moves) with the given port states.
    fn ports_window(states: &[argus_common::IbPortState]) -> AggregatedMetrics {
        AggregatedMetrics {
            ib_port_states: states.to_vec(),
            ..Default::default()
        }
    }

    #[test]
    fn link_degradation_port_never_active_is_ignored() {
        // An unused or unplugged port: down from the first window on.
        let mut rule = RdmaLinkDegradationRule::default();
        let window = ports_window(&[
            port_state("mlx5_0", 1, true),
            port_state("mlx5_0", 2, false),
        ]);
        for w in 0..300 {
            assert!(rule.evaluate_mut(&window).is_none(), "window {w}");
        }
    }

    #[test]
    fn link_degradation_only_port_down_is_critical_until_it_returns() {
        let mut rule = RdmaLinkDegradationRule::default();
        let up = ports_window(&[port_state("mlx5_0", 1, true)]);
        let down = ports_window(&[port_state("mlx5_0", 1, false)]);
        for _ in 0..20 {
            assert!(rule.evaluate_mut(&up).is_none());
        }
        // No counter moves after the port went down. The alert must not fade.
        for w in 0..1000 {
            let alert = rule
                .evaluate_mut(&down)
                .unwrap_or_else(|| panic!("window {w}: port is down but no alert"));
            assert_eq!(alert.severity, HealthState::Critical, "window {w}");
            assert!(
                alert.message.contains("mlx5_0 port 1 (1: DOWN)"),
                "{}",
                alert.message
            );
            assert!(alert.message.contains("1 of 1"), "{}", alert.message);
        }
        for w in 0..20 {
            assert!(rule.evaluate_mut(&up).is_none(), "window {w} after return");
        }
    }

    #[test]
    fn link_degradation_one_of_two_ports_down_is_degraded() {
        let mut rule = RdmaLinkDegradationRule::default();
        let both_up = ports_window(&[port_state("mlx5_0", 1, true), port_state("mlx5_1", 1, true)]);
        let one_down = ports_window(&[
            port_state("mlx5_0", 1, true),
            port_state("mlx5_1", 1, false),
        ]);
        let both_down = ports_window(&[
            port_state("mlx5_0", 1, false),
            port_state("mlx5_1", 1, false),
        ]);
        for _ in 0..5 {
            assert!(rule.evaluate_mut(&both_up).is_none());
        }

        for w in 0..300 {
            let alert = rule.evaluate_mut(&one_down).expect("one rail is down");
            assert_eq!(alert.severity, HealthState::Degraded, "window {w}");
            assert!(alert.message.contains("mlx5_1 port 1"), "{}", alert.message);
            assert!(!alert.message.contains("mlx5_0"), "{}", alert.message);
            assert!(alert.message.contains("1 of 2"), "{}", alert.message);
        }

        let alert = rule.evaluate_mut(&both_down).expect("both rails are down");
        assert_eq!(alert.severity, HealthState::Critical);
        assert!(alert.message.contains("2 of 2"), "{}", alert.message);

        let alert = rule
            .evaluate_mut(&one_down)
            .expect("one rail is still down");
        assert_eq!(alert.severity, HealthState::Degraded);
        assert!(rule.evaluate_mut(&both_up).is_none());
    }

    #[test]
    fn link_degradation_same_port_number_on_another_device_is_its_own_port() {
        // Only mlx5_0 port 1 was ever active. mlx5_1 port 1 being down must
        // not count as a monitored port going down.
        let mut rule = RdmaLinkDegradationRule::default();
        let window = ports_window(&[
            port_state("mlx5_0", 1, true),
            port_state("mlx5_1", 1, false),
        ]);
        for w in 0..50 {
            assert!(rule.evaluate_mut(&window).is_none(), "window {w}");
        }
    }

    #[test]
    fn link_degradation_counter_critical_outranks_port_degraded() {
        let mut rule = RdmaLinkDegradationRule::default();
        let both_up = ports_window(&[port_state("mlx5_0", 1, true), port_state("mlx5_1", 1, true)]);
        rule.evaluate_mut(&both_up);

        // One rail down (DEGRADED) while the other reports link recovery
        // (CRITICAL from the counters): the more severe alert is kept.
        let mut window = ports_window(&[
            port_state("mlx5_0", 1, true),
            port_state("mlx5_1", 1, false),
        ]);
        window.ib_counter_deltas.link_error_recovery_delta = 2;
        let alert = rule.evaluate_mut(&window).expect("must alert");
        assert_eq!(alert.severity, HealthState::Critical);
        assert!(
            !alert.message.starts_with("Port not active"),
            "{}",
            alert.message
        );

        // Without the counter event the port alert is back.
        window.ib_counter_deltas.link_error_recovery_delta = 0;
        let alert = rule.evaluate_mut(&window).expect("must alert");
        assert_eq!(alert.severity, HealthState::Degraded);
        assert!(
            alert.message.starts_with("Port not active"),
            "{}",
            alert.message
        );
    }

    #[test]
    fn link_degradation_without_port_states_is_unchanged() {
        // Mock and replay modes feed no port states.
        let mut rule = RdmaLinkDegradationRule::default();
        for w in 0..50 {
            assert!(rule.evaluate_mut(&link_window(0)).is_none(), "window {w}");
        }
    }

    // ─── RdmaLinkDegradationRule: scale of the budget and z-score layers ───

    /// A busy window (1 GB of traffic) with the error counts `edit` sets.
    fn busy_window(edit: impl FnOnce(&mut IbCounterDeltas)) -> AggregatedMetrics {
        let mut deltas = IbCounterDeltas {
            port_rcv_data_delta: 250_000_000,
            ..Default::default()
        };
        edit(&mut deltas);
        AggregatedMetrics {
            ib_counter_deltas: deltas,
            ..Default::default()
        }
    }

    /// A rule that has seen 30 busy windows without any error.
    fn rule_with_clean_history() -> RdmaLinkDegradationRule {
        let mut rule = RdmaLinkDegradationRule::default();
        for _ in 0..30 {
            assert!(rule.evaluate_mut(&busy_window(|_| {})).is_none());
        }
        rule
    }

    #[test]
    fn link_degradation_small_counts_after_clean_history_do_not_alert() {
        // Before the fix "1, then 2" read as z = 6.3 and raised CRITICAL,
        // for every one of these signals.
        type Set = fn(&mut IbCounterDeltas, u64);
        let signals: [(&str, Set); 4] = [
            ("symbol errors", |d, n| d.symbol_error_delta = n),
            ("receive errors", |d, n| d.port_rcv_errors_delta = n),
            ("xmit discards", |d, n| d.port_xmit_discards_delta = n),
            ("soft errors", |d, n| d.rxe_seq_error_delta = n),
        ];
        for (name, set) in signals {
            let mut rule = rule_with_clean_history();
            for n in [1, 2, 3, 0, 0, 5] {
                let alert = rule.evaluate_mut(&busy_window(|d| set(d, n)));
                assert!(alert.is_none(), "{name} +{n}: {alert:?}");
            }
        }
    }

    #[test]
    fn link_degradation_z_score_critical_needs_ten_times_the_budget() {
        // 3 discards, then a jump. The z-score is above 6 in every case; the
        // count decides between DEGRADED and CRITICAL.
        let cases = [
            (8, HealthState::Degraded),
            (50, HealthState::Degraded),
            (51, HealthState::Critical),
            (800, HealthState::Critical),
        ];
        for (discards, want) in cases {
            let mut rule = rule_with_clean_history();
            assert!(rule
                .evaluate_mut(&busy_window(|d| d.port_xmit_discards_delta = 3))
                .is_none());
            let alert = rule
                .evaluate_mut(&busy_window(|d| d.port_xmit_discards_delta = discards))
                .unwrap_or_else(|| panic!("{discards} discards after 3 is an anomaly"));
            assert!(
                alert.message.starts_with("Error rate anomaly"),
                "{}",
                alert.message
            );
            assert_eq!(alert.severity, want, "{discards} discards");
        }
    }

    #[test]
    fn link_degradation_receive_errors_count_toward_the_budget() {
        // The first receive errors ever on a clean link. Before the fix none
        // of these raised anything.
        let cases = [
            (5, None),
            (6, Some(HealthState::Degraded)),
            (50, Some(HealthState::Degraded)),
            (51, Some(HealthState::Critical)),
            (1000, Some(HealthState::Critical)),
        ];
        for (rcv_errors, want) in cases {
            let mut rule = rule_with_clean_history();
            let alert = rule.evaluate_mut(&busy_window(|d| d.port_rcv_errors_delta = rcv_errors));
            assert_eq!(
                alert.as_ref().map(|a| a.severity),
                want,
                "rcv_err +{rcv_errors}"
            );
            if let Some(alert) = alert {
                assert!(
                    alert.message.starts_with("IB errors above budget"),
                    "{}",
                    alert.message
                );
            }
        }

        // Symbol errors and receive errors add up.
        let mut rule = rule_with_clean_history();
        let alert = rule
            .evaluate_mut(&busy_window(|d| {
                d.symbol_error_delta = 3;
                d.port_rcv_errors_delta = 3;
            }))
            .expect("3 + 3 is above the budget of 5");
        assert_eq!(alert.severity, HealthState::Degraded);
        assert!(alert.message.contains("(6 > 5)"), "{}", alert.message);

        // Xmit discards are a congestion signal and stay out of the budget.
        let mut rule = rule_with_clean_history();
        let alert = rule.evaluate_mut(&busy_window(|d| {
            d.symbol_error_delta = 3;
            d.port_xmit_discards_delta = 3;
        }));
        assert!(alert.is_none(), "{alert:?}");
    }

    // ─── ThroughputDropRule: corroboration tests ─────────────────────────
    //
    // The rule MUST NOT fire on bare throughput drops without an
    // independent impairment signal — that's the false-positive case
    // on academic clusters where idle nodes are normal. It MUST fire
    // when a drop coincides with hard errors, link events, or CQ stalls.

    fn throughput_metrics(rx_bytes: u64, xmit_bytes: u64) -> AggregatedMetrics {
        // Both _delta fields are in IB native 4-byte units; the rule's
        // throughput_bytes() multiplies by 4 internally.
        AggregatedMetrics {
            ib_counter_deltas: IbCounterDeltas {
                port_rcv_data_delta: rx_bytes / 4,
                port_xmit_data_delta: xmit_bytes / 4,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    #[test]
    fn throughput_drop_alone_does_not_fire() {
        let mut rule = ThroughputDropRule::default();

        // Warm the rule with high-throughput windows (workload running)
        for _ in 0..20 {
            rule.evaluate_mut(&throughput_metrics(1_000_000, 1_000_000));
        }

        // Workload ends — throughput collapses to zero with NO errors.
        // This is the bare-drop case the rule must ignore.
        let idle = throughput_metrics(0, 0);
        let alert = rule.evaluate_mut(&idle);
        assert!(
            alert.is_none(),
            "bare throughput drop with no corroborating signal must NOT fire — got {:?}",
            alert.map(|a| (a.severity, a.message))
        );

        // Sustained idle: still must not fire over many windows.
        for _ in 0..50 {
            assert!(
                rule.evaluate_mut(&idle).is_none(),
                "sustained idle must keep the rule silent"
            );
        }
    }

    #[test]
    fn throughput_drop_with_hard_errors_fires_critical() {
        let mut rule = ThroughputDropRule::default();
        for _ in 0..20 {
            rule.evaluate_mut(&throughput_metrics(1_000_000, 1_000_000));
        }

        let drop_with_errors = AggregatedMetrics {
            ib_counter_deltas: IbCounterDeltas {
                port_rcv_data_delta: 0,
                port_xmit_data_delta: 0,
                symbol_error_delta: 5,
                ..Default::default()
            },
            ..Default::default()
        };
        let alert = rule.evaluate_mut(&drop_with_errors).expect("must fire");
        assert_eq!(alert.severity, HealthState::Critical);
        assert!(
            alert.message.contains("hard error"),
            "alert message should cite corroborating evidence; got: {}",
            alert.message
        );
    }

    #[test]
    fn throughput_drop_with_link_recovery_fires() {
        let mut rule = ThroughputDropRule::default();
        for _ in 0..20 {
            rule.evaluate_mut(&throughput_metrics(1_000_000, 1_000_000));
        }
        let drop_with_recovery = AggregatedMetrics {
            ib_counter_deltas: IbCounterDeltas {
                port_rcv_data_delta: 0,
                port_xmit_data_delta: 0,
                link_error_recovery_delta: 1,
                ..Default::default()
            },
            ..Default::default()
        };
        let alert = rule.evaluate_mut(&drop_with_recovery).expect("must fire");
        // 100% drop → Critical; corroborated by link-recovery.
        assert_eq!(alert.severity, HealthState::Critical);
        assert!(alert.message.contains("link-recovery"));
    }

    #[test]
    fn throughput_drop_with_cq_stalls_fires() {
        let mut rule = ThroughputDropRule::default();
        for _ in 0..20 {
            rule.evaluate_mut(&throughput_metrics(1_000_000, 1_000_000));
        }
        let drop_with_stalls = AggregatedMetrics {
            ib_counter_deltas: IbCounterDeltas {
                port_rcv_data_delta: 0,
                port_xmit_data_delta: 0,
                ..Default::default()
            },
            cq_jitter: argus_common::CqJitterMetrics {
                completion_count: 100,
                stall_count: 5,
                ..Default::default()
            },
            ..Default::default()
        };
        let alert = rule.evaluate_mut(&drop_with_stalls).expect("must fire");
        assert_eq!(alert.severity, HealthState::Critical);
    }

    #[test]
    fn partial_drop_with_corroboration_fires_degraded() {
        let mut rule = ThroughputDropRule::default();
        // Warm-up: 2_000_000 bytes per window (rcv 1M + xmit 1M).
        for _ in 0..20 {
            rule.evaluate_mut(&throughput_metrics(1_000_000, 1_000_000));
        }
        // 60% drop → current = 800_000 bytes. port_*_data_delta is in
        // 4-byte units, so deltas of 100_000 each → throughput_bytes()
        // returns (100_000 + 100_000) * 4 = 800_000.
        let partial = AggregatedMetrics {
            ib_counter_deltas: IbCounterDeltas {
                port_rcv_data_delta: 100_000,
                port_xmit_data_delta: 100_000,
                symbol_error_delta: 2,
                ..Default::default()
            },
            ..Default::default()
        };
        let alert = rule.evaluate_mut(&partial).expect("must fire");
        assert_eq!(
            alert.severity,
            HealthState::Degraded,
            "60% drop is below the 80% Critical threshold"
        );
    }
}
