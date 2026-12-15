//! Regression tests that drive the whole pipeline with synthetic sysfs
//! counter series, one absolute counter reading per window, the same way
//! live mode feeds it. Each test pins down a failure found in review.

use argus_agent::capabilities::FabricEnv;
use argus_agent::config::DetectionConfig;
use argus_agent::pipeline::Pipeline;
use argus_common::{
    Alert, ArgusEvent, HardwareCounter, HardwareCounterEvent, HealthState, IbPortState,
};

/// Pipeline with a fixed CPU count so results do not depend on the host.
fn pipeline() -> Pipeline {
    let config = DetectionConfig {
        num_cpus: 4,
        ..DetectionConfig::default()
    };
    Pipeline::with_fabric(4, FabricEnv::synthetic(), &config)
}

/// Feed one absolute counter reading for port 1 of `device`.
fn read_counter_on(p: &mut Pipeline, device: &str, counter: HardwareCounter) {
    p.ingest(&ArgusEvent::HardwareCounter(HardwareCounterEvent {
        timestamp_ns: 1,
        device: device.into(),
        port_num: 1,
        counter,
    }));
}

/// Feed one absolute counter reading for port 1 of a single-HCA node.
fn read_counter(p: &mut Pipeline, counter: HardwareCounter) {
    read_counter_on(p, "mlx5_0", counter);
}

/// Close the current window: evaluate, return (alerts, state), reset.
fn end_window(p: &mut Pipeline) -> (Vec<Alert>, HealthState) {
    let alerts = p.evaluate();
    let state = p.detection_engine().current_state();
    p.reset_window();
    (alerts, state)
}

fn has_alert(alerts: &[Alert], kind: &str) -> bool {
    alerts.iter().any(|a| a.kind_name() == kind)
}

/// IB data counters are in 4-byte units: 250M units = 1 GB per window.
const DATA_PER_WINDOW: u64 = 250_000_000;

// A job that ends cleanly must not look like a fault.
// Before the fix this series raised `throughput_drop` CRITICAL in every idle
// window and held the node in Critical indefinitely.
#[test]
fn job_end_without_errors_stays_healthy() {
    let mut p = pipeline();
    let mut rcv_data = 0u64;

    // Job running: steady traffic, no errors.
    for w in 0..100 {
        rcv_data += DATA_PER_WINDOW;
        read_counter(&mut p, HardwareCounter::PortRcvData(rcv_data));
        read_counter(&mut p, HardwareCounter::SymbolErrors(0));
        let (alerts, state) = end_window(&mut p);
        assert!(
            alerts.is_empty(),
            "window {w}: unexpected alerts {alerts:?}"
        );
        assert_eq!(state, HealthState::Healthy, "window {w}");
    }

    // Job ended: counters stop moving. Still no errors.
    for w in 100..400 {
        read_counter(&mut p, HardwareCounter::PortRcvData(rcv_data));
        read_counter(&mut p, HardwareCounter::SymbolErrors(0));
        let (alerts, state) = end_window(&mut p);
        assert!(
            !has_alert(&alerts, "throughput_drop"),
            "window {w}: throughput_drop fired on a clean job end"
        );
        assert_eq!(
            state,
            HealthState::Healthy,
            "window {w}: node left Healthy after a clean job end"
        );
    }
}

// The other direction: a traffic collapse that comes with errors is still
// reported.
#[test]
fn traffic_collapse_with_errors_still_alerts() {
    let mut p = pipeline();
    let mut rcv_data = 0u64;
    let mut symbol_errors = 0u64;

    for _ in 0..100 {
        rcv_data += DATA_PER_WINDOW;
        read_counter(&mut p, HardwareCounter::PortRcvData(rcv_data));
        read_counter(&mut p, HardwareCounter::SymbolErrors(symbol_errors));
        end_window(&mut p);
    }

    // Link goes bad: traffic falls to 10% and symbol errors climb.
    let mut saw_throughput_drop = false;
    let mut left_healthy = false;
    for _ in 0..5 {
        rcv_data += DATA_PER_WINDOW / 10;
        symbol_errors += 20;
        read_counter(&mut p, HardwareCounter::PortRcvData(rcv_data));
        read_counter(&mut p, HardwareCounter::SymbolErrors(symbol_errors));
        let (alerts, state) = end_window(&mut p);
        saw_throughput_drop |= has_alert(&alerts, "throughput_drop");
        left_healthy |= state != HealthState::Healthy;
    }
    assert!(
        saw_throughput_drop,
        "throughput_drop must fire when errors accompany the drop"
    );
    assert!(left_healthy, "node must leave Healthy");
}

// Two HCAs that both have a port 1. Port numbers are only unique within a
// device. Before the fix the two readings overwrote each other's baseline, so
// an idle node reported the difference between their lifetime totals as new
// errors and new traffic in every window, and went Critical.
#[test]
fn two_devices_with_the_same_port_number_do_not_mix() {
    let mut p = pipeline();

    // Lifetime totals differ between the devices; nothing is moving.
    for w in 0..20 {
        read_counter_on(&mut p, "mlx5_0", HardwareCounter::SymbolErrors(1000));
        read_counter_on(
            &mut p,
            "mlx5_0",
            HardwareCounter::PortRcvData(9_000_000_000),
        );
        read_counter_on(&mut p, "mlx5_1", HardwareCounter::SymbolErrors(0));
        read_counter_on(&mut p, "mlx5_1", HardwareCounter::PortRcvData(5));

        let d = &p.current_metrics().ib_counter_deltas;
        assert_eq!(d.symbol_error_delta, 0, "window {w}: phantom symbol errors");
        assert_eq!(d.throughput_bytes(), 0, "window {w}: phantom traffic");

        let (alerts, state) = end_window(&mut p);
        assert!(
            alerts.is_empty(),
            "window {w}: unexpected alerts {alerts:?}"
        );
        assert_eq!(state, HealthState::Healthy, "window {w}");
    }

    // Real errors on the second device only: the delta is exactly its own.
    read_counter_on(&mut p, "mlx5_0", HardwareCounter::SymbolErrors(1000));
    read_counter_on(
        &mut p,
        "mlx5_0",
        HardwareCounter::PortRcvData(9_000_000_000),
    );
    read_counter_on(&mut p, "mlx5_1", HardwareCounter::SymbolErrors(3));
    read_counter_on(&mut p, "mlx5_1", HardwareCounter::PortRcvData(5));
    assert_eq!(p.current_metrics().ib_counter_deltas.symbol_error_delta, 3);
}

// A cable that takes a few symbol errors in every window. No single window
// exceeds the per-window budget of 5 and the error-rate baseline adapts, so
// before the fix this series was Degraded for 16 windows and then Healthy for
// good while the errors carried on.
#[test]
fn steady_low_level_symbol_errors_stay_degraded() {
    let mut p = pipeline();
    let mut rcv_data = 0u64;
    let mut symbol_errors = 0u64;

    // Clean link under load.
    for w in 0..40 {
        rcv_data += DATA_PER_WINDOW;
        read_counter(&mut p, HardwareCounter::PortRcvData(rcv_data));
        read_counter(&mut p, HardwareCounter::SymbolErrors(symbol_errors));
        let (_, state) = end_window(&mut p);
        assert_eq!(state, HealthState::Healthy, "window {w}");
    }

    // Errors ramp 1, 2, 3, 4, 5 and then stay at 5 per window.
    for w in 0..300u64 {
        rcv_data += DATA_PER_WINDOW;
        symbol_errors += (w + 1).min(5);
        read_counter(&mut p, HardwareCounter::PortRcvData(rcv_data));
        read_counter(&mut p, HardwareCounter::SymbolErrors(symbol_errors));
        let (_, state) = end_window(&mut p);
        if w >= 20 {
            assert_eq!(
                state,
                HealthState::Degraded,
                "error window {w}: a link with steady errors must stay Degraded"
            );
        }
    }

    // Cable replaced: errors stop, traffic continues. The node recovers.
    let mut healthy_at = None;
    for w in 0..80 {
        rcv_data += DATA_PER_WINDOW;
        read_counter(&mut p, HardwareCounter::PortRcvData(rcv_data));
        read_counter(&mut p, HardwareCounter::SymbolErrors(symbol_errors));
        let (_, state) = end_window(&mut p);
        if state == HealthState::Healthy {
            healthy_at.get_or_insert(w);
        } else {
            assert!(
                healthy_at.is_none(),
                "clean window {w}: left Healthy again after recovering"
            );
        }
    }
    let healthy_at = healthy_at.expect("node never recovered after the errors stopped");
    assert!(healthy_at <= 40, "recovery took {healthy_at} clean windows");
}

/// Link state of port 1 of `device`, as the sysfs reader reports it.
fn port_state(device: &str, active: bool) -> IbPortState {
    IbPortState {
        device: device.into(),
        port: 1,
        active,
        state: if active { "4: ACTIVE" } else { "1: DOWN" }.into(),
    }
}

// A cable is pulled on an idle node and stays out. The only counter that
// moves is `link_downed`, once. Before the fix the node was Degraded for 22
// windows and then Healthy with the link still down.
#[test]
fn link_that_goes_down_and_stays_down_stays_critical() {
    let mut p = pipeline();

    for w in 0..20 {
        read_counter(&mut p, HardwareCounter::LinkDowned(0));
        read_counter(&mut p, HardwareCounter::PortRcvData(0));
        p.set_ib_port_states(vec![port_state("mlx5_0", true)]);
        let (alerts, state) = end_window(&mut p);
        assert!(alerts.is_empty(), "window {w}: {alerts:?}");
        assert_eq!(state, HealthState::Healthy, "window {w}");
    }

    // Link drops: one increment, then every counter stands still.
    for w in 0..400 {
        read_counter(&mut p, HardwareCounter::LinkDowned(1));
        read_counter(&mut p, HardwareCounter::PortRcvData(0));
        p.set_ib_port_states(vec![port_state("mlx5_0", false)]);
        let (alerts, state) = end_window(&mut p);
        assert!(
            has_alert(&alerts, "rdma_link_degradation"),
            "down window {w}: no alert while the port is down"
        );
        // Healthy -> Degraded -> Critical takes the state machine 3 windows.
        if w >= 3 {
            assert_eq!(
                state,
                HealthState::Critical,
                "down window {w}: the only port is down"
            );
        }
    }

    // Cable back in: the node recovers and stays recovered.
    let mut healthy_at = None;
    for w in 0..80 {
        read_counter(&mut p, HardwareCounter::LinkDowned(1));
        read_counter(&mut p, HardwareCounter::PortRcvData(0));
        p.set_ib_port_states(vec![port_state("mlx5_0", true)]);
        let (_, state) = end_window(&mut p);
        if state == HealthState::Healthy {
            healthy_at.get_or_insert(w);
        } else {
            assert!(healthy_at.is_none(), "window {w}: left Healthy again");
        }
    }
    let healthy_at = healthy_at.expect("node never recovered after the link returned");
    assert!(healthy_at <= 40, "recovery took {healthy_at} windows");
}

// Dual-rail node: one rail drops, the other keeps working. The node must
// show the loss for as long as it lasts, but one working rail is not
// Critical.
#[test]
fn one_rail_down_of_two_stays_degraded() {
    let mut p = pipeline();

    for w in 0..20 {
        read_counter_on(&mut p, "mlx5_0", HardwareCounter::LinkDowned(0));
        read_counter_on(&mut p, "mlx5_1", HardwareCounter::LinkDowned(0));
        p.set_ib_port_states(vec![port_state("mlx5_0", true), port_state("mlx5_1", true)]);
        let (_, state) = end_window(&mut p);
        assert_eq!(state, HealthState::Healthy, "window {w}");
    }

    for w in 0..400 {
        read_counter_on(&mut p, "mlx5_0", HardwareCounter::LinkDowned(0));
        read_counter_on(&mut p, "mlx5_1", HardwareCounter::LinkDowned(1));
        p.set_ib_port_states(vec![
            port_state("mlx5_0", true),
            port_state("mlx5_1", false),
        ]);
        let (_, state) = end_window(&mut p);
        assert_ne!(
            state,
            HealthState::Critical,
            "down window {w}: one rail is still up"
        );
        if w >= 2 {
            assert_eq!(state, HealthState::Degraded, "down window {w}");
        }
    }
}

// A port that is down when the agent starts and never comes up (unused
// second port, no cable) must not hold the node unhealthy.
#[test]
fn port_that_was_never_active_is_ignored() {
    let mut p = pipeline();
    for w in 0..100 {
        read_counter_on(&mut p, "mlx5_0", HardwareCounter::LinkDowned(0));
        read_counter_on(&mut p, "mlx5_1", HardwareCounter::LinkDowned(0));
        p.set_ib_port_states(vec![
            port_state("mlx5_0", true),
            port_state("mlx5_1", false),
        ]);
        let (alerts, state) = end_window(&mut p);
        assert!(alerts.is_empty(), "window {w}: {alerts:?}");
        assert_eq!(state, HealthState::Healthy, "window {w}");
    }
}

/// What one bad window, or two, does to the state. The link is healthy for
/// 30 windows, then `bad` gives the increments of (symbol errors, link error
/// recovery, link downed) for each of the following 60 windows.
/// Returns the alerts of the first bad window and the state after each of
/// the 60 windows.
fn states_after(
    busy: bool,
    bad: impl Fn(u64) -> (u64, u64, u64),
) -> (Vec<Alert>, Vec<HealthState>) {
    let mut p = pipeline();
    let (mut rcv_data, mut symbol, mut recovery, mut downed) = (0u64, 0u64, 0u64, 0u64);
    let mut first_alerts = Vec::new();
    let mut states = Vec::new();
    for w in 0..90u64 {
        if busy {
            rcv_data += DATA_PER_WINDOW;
        }
        if w >= 30 {
            let (s, r, d) = bad(w - 30);
            symbol += s;
            recovery += r;
            downed += d;
        }
        read_counter(&mut p, HardwareCounter::PortRcvData(rcv_data));
        read_counter(&mut p, HardwareCounter::SymbolErrors(symbol));
        read_counter(&mut p, HardwareCounter::LinkErrorRecovery(recovery));
        read_counter(&mut p, HardwareCounter::LinkDowned(downed));
        let (alerts, state) = end_window(&mut p);
        if w < 30 {
            assert!(alerts.is_empty(), "healthy window {w}: {alerts:?}");
            assert_eq!(state, HealthState::Healthy, "healthy window {w}");
        } else {
            if w == 30 {
                first_alerts = alerts;
            }
            states.push(state);
        }
    }
    (first_alerts, states)
}

/// `count` windows of `state`, the first one at index 1, Healthy otherwise.
fn assert_unhealthy_run(states: &[HealthState], state: HealthState, count: usize, case: &str) {
    for (w, got) in states.iter().enumerate() {
        let want = if (1..=count).contains(&w) {
            state
        } else {
            HealthState::Healthy
        };
        assert_eq!(*got, want, "{case}: window {w} of {states:?}");
    }
}

// One window with a Critical-level link alert (a link retrain, a link flap,
// a burst of errors) is a real event, and its alert lasts one window only.
// The node is Degraded for the next 14 windows so that the event stays
// visible, and it never reaches Critical. This is intended (owner's decision,
// 2026-12-14). The numbers follow from the score smoothing and the state
// machine defaults: a test failure here means detection sensitivity changed.
#[test]
fn one_severe_window_is_degraded_for_a_while_never_critical() {
    let cases: [(&str, (u64, u64, u64)); 3] = [
        ("link_error_recovery +1", (0, 1, 0)),
        ("link_downed +1", (0, 0, 1)),
        ("symbol_error +500", (500, 0, 0)),
    ];
    for (case, increments) in cases {
        let (alerts, states) = states_after(true, |w| if w == 0 { increments } else { (0, 0, 0) });
        assert!(
            alerts.iter().any(|a| a.severity == HealthState::Critical),
            "{case}: {alerts:?}"
        );
        assert_unhealthy_run(&states, HealthState::Degraded, 14, case);
    }

    // On an idle link the score is carried forward while there is no IB
    // signal, so the same event is held longer.
    let (_, states) = states_after(false, |w| if w == 0 { (0, 1, 0) } else { (0, 0, 0) });
    assert_unhealthy_run(&states, HealthState::Degraded, 22, "idle link");
}

// One window with a Degraded-level alert does not change the state: that
// takes a second bad window.
#[test]
fn one_mild_window_changes_nothing_two_in_a_row_do() {
    let (alerts, states) = states_after(true, |w| if w == 0 { (6, 0, 0) } else { (0, 0, 0) });
    assert!(
        alerts.iter().any(|a| a.severity == HealthState::Degraded),
        "{alerts:?}"
    );
    assert!(
        !alerts.iter().any(|a| a.severity == HealthState::Critical),
        "{alerts:?}"
    );
    assert_unhealthy_run(&states, HealthState::Degraded, 0, "one mild window");

    let (_, states) = states_after(true, |w| if w < 2 { (6, 0, 0) } else { (0, 0, 0) });
    assert_unhealthy_run(&states, HealthState::Degraded, 11, "two mild windows");
}

// Small error counts after a clean history are not an anomaly. Before the
// fix one error followed by two in the next window read as z = 6.3, raised
// CRITICAL and held the node in Degraded for 14 windows.
#[test]
fn small_error_counts_after_a_clean_history_stay_healthy() {
    type MakeCounter = fn(u64) -> HardwareCounter;
    let counters: [(&str, MakeCounter); 3] = [
        ("symbol errors", HardwareCounter::SymbolErrors),
        ("receive errors", HardwareCounter::PortRcvErrors),
        ("xmit discards", HardwareCounter::PortXmitDiscards),
    ];
    for (name, counter) in counters {
        let mut p = pipeline();
        let (mut rcv_data, mut errors) = (0u64, 0u64);
        for w in 0..80u64 {
            rcv_data += DATA_PER_WINDOW;
            // Windows 30, 31 and 32 take 1, 2 and 3 errors.
            if (30..33).contains(&w) {
                errors += w - 29;
            }
            read_counter(&mut p, HardwareCounter::PortRcvData(rcv_data));
            read_counter(&mut p, counter(errors));
            let (alerts, state) = end_window(&mut p);
            assert!(alerts.is_empty(), "{name}, window {w}: {alerts:?}");
            assert_eq!(state, HealthState::Healthy, "{name}, window {w}");
        }
    }
}

// A first burst of receive errors on a clean link must be reported. Before
// the fix 1000 receive errors in one window raised nothing: they were not
// in the error budget, and a z-score against a clean history reads 0.
#[test]
fn first_burst_of_receive_errors_is_reported() {
    let mut p = pipeline();
    let (mut rcv_data, mut rcv_errors) = (0u64, 0u64);
    let mut states = Vec::new();
    for w in 0..60u64 {
        rcv_data += DATA_PER_WINDOW;
        if w == 30 {
            rcv_errors += 1000;
        }
        read_counter(&mut p, HardwareCounter::PortRcvData(rcv_data));
        read_counter(&mut p, HardwareCounter::PortRcvErrors(rcv_errors));
        let (alerts, state) = end_window(&mut p);
        if w == 30 {
            assert!(
                alerts
                    .iter()
                    .any(|a| a.kind_name() == "rdma_link_degradation"
                        && a.severity == HealthState::Critical),
                "burst window: {alerts:?}"
            );
        } else if w < 30 {
            assert!(alerts.is_empty(), "window {w}: {alerts:?}");
            assert_eq!(state, HealthState::Healthy, "window {w}");
        }
        if w >= 30 {
            states.push(state);
        }
    }
    // One severe window: Degraded for 14 windows, as for symbol errors.
    assert_unhealthy_run(&states, HealthState::Degraded, 14, "rcv_err +1000");
}
