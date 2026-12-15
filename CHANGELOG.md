# Changelog

All notable changes are recorded here. Versions follow semver.

## [Unreleased]

### Fixed — eBPF setup installs the pinned `bpf-linker`

`just setup-ebpf`, `scripts/install.sh` and `docs/hpc-build.md` ran
`cargo install bpf-linker` without a version. That now resolves to
0.13.0, which needs a system LLVM (`llvm-config`) and fails to install
on a host without one, so the eBPF programs could not be built. All
three now install 0.9.13, the version CI, the build containers and the
Spack package already pin.

## [0.1.12] — 2026-12-14

### Fixed — small error counts no longer read as an anomaly (detection sensitivity)

The z-score layer of `RdmaLinkDegradationRule` has no scale of its own.
After a clean history, one error followed by two in the next window
read as z = 6.3 and raised CRITICAL, which held the node in DEGRADED
for 14 windows. This happened for symbol errors, receive errors, xmit
discards and rxe soft errors alike. The layer now judges a signal only
when it has more errors in the window than the error budget (5), and
its size alone gives CRITICAL only above ten times the budget (50), the
scale the budget layer already uses. Counts of 1 to 5 per window are
left to the persistence check (hard errors in 10 of the last 20
windows).

### Changed — receive errors count toward the error budget (detection sensitivity)

`port_rcv_errors` was judged by z-score only, and a z-score against a
clean history reads 0: a first burst of 1000 receive errors in one
window raised nothing, and 1000 per window for three windows raised one
DEGRADED alert while the node stayed HEALTHY. Receive errors are now
added to the hard errors in the budget check of the link rule: more
than 5 in a window raise DEGRADED, more than 50 CRITICAL, with the
message "IB errors above budget". Sites whose links routinely take more
than 5 receive errors per window will see alerts they did not see
before. Xmit discards and rxe soft errors stay out of the budget.

### Tests — the effect of a single bad window is pinned

No behaviour change. One window with a Critical-level link alert (a
link retrain, a link flap, a burst of errors) puts the node in DEGRADED
for 14 windows (22 on an idle link) and never in CRITICAL; one window
with a DEGRADED-level alert changes nothing, two in a row give
DEGRADED. This was reviewed and kept as intended. Regression tests now
fix these numbers, and the `StateMachineConfig` comment and the
detection analysis say that the entry dwell is counted on the smoothed
score.

## [0.1.11] — 2026-12-14

### Changed — per-port counter series carry their own port (metric values)

Every `argus_ib_*_delta` and `argus_ib_throughput_*` series was set
from the node-wide totals, once per discovered port. On a node with
more than one port all `{device,port}` series therefore showed the same
sum, a `sum()` over them counted the node once per port, and a rule
such as `argus_ib_link_downed_delta > 0` fired for every port of the
node. Each series now carries only the values of its own port; summing
over the ports of a node gives the node total. Metric names and labels
are unchanged, and nodes with a single port export the same values as
before. A discovered port none of whose counters could be read in a
window is exported as zeros. Detection is not affected: the rules still
evaluate the node-wide totals.

### Changed — a port that stays down keeps the node unhealthy (detection sensitivity)

Error counters only move when something happens, so a link that went
down and stayed down showed one `link_downed` increment and then
nothing: the node was DEGRADED for about a minute and then HEALTHY with
the link still down. The agent now reads each port's sysfs `state` once
per window. A port counts as monitored once it has been seen ACTIVE
since the agent started. While a monitored port is not ACTIVE,
`RdmaLinkDegradationRule` raises DEGRADED, or CRITICAL when no
monitored port is left ACTIVE, for as long as that lasts. On a
single-port node a pulled cable gives CRITICAL from the fourth window
on; on a dual-rail node one dead rail gives DEGRADED. A port that has
never been ACTIVE since start (unused, unplugged) is ignored, so a
port that is already down when the agent starts is not reported. The
alert message starts with "Port not active" and names the device, the
port and its state. `/status` gains an `ib_port_states` list.

## [0.1.10] — 2026-12-14 (production stabilization pass)

### Fixed — systemd watchdog killed the daemon every 120 seconds

The shipped unit sets `WatchdogSec=120`, but the agent never sent a
keepalive, so systemd aborted and restarted `argusd` every two minutes.
Each restart threw away the detection baselines and the health state.
The agent now sends `WATCHDOG=1` from the main loop at half the
configured interval. Nothing changes when it is not started by systemd.
No unit file change is needed.

### Changed — steady low-level link errors hold DEGRADED (detection sensitivity)

A link taking a few hard errors in every window stayed under the
per-window error budget, the error-rate baseline adapted to it, and the
node went back to HEALTHY while the errors carried on.
`RdmaLinkDegradationRule` now also raises DEGRADED when hard errors
(symbol, link integrity, buffer overrun, remote physical) appear in at
least 10 of the last 20 windows, whatever the count. With the default
3 s window: errors in every window give DEGRADED after 30 s, held as
long as they last, and HEALTHY about a minute after they stop. Errors
in every third window, or a burst shorter than 30 s, do not trigger it.
This condition never raises CRITICAL by itself, so it cannot drain a
node. The alert message starts with "Sustained link errors".

### Added — pipeline regression tests

`argus-agent/tests/detector_regressions.rs` drives the whole pipeline
with synthetic counter series, one reading per window: a job ending
cleanly, traffic collapsing together with errors, two HCAs that share a
port number, and steady low-level symbol errors.
`argus-agent/tests/watchdog_keepalive.rs` starts the real binary and
waits for keepalives on a notify socket. The scenario test harness no
longer replays counter readings at HEALTHY checkpoints, which turned a
single error into one error per window.

### Fixed — dual-rail counter aliasing (correctness)

`HardwareCounterEvent` now carries the IB device name, and the
aggregator keys per-counter delta state by *(device, port, counter)*
instead of *(port, counter)*. Port numbers restart at 1 on every HCA,
so on dual-rail nodes (`mlx5_0` + `mlx5_1`, both port 1) the old key
collided: each window diffed one card's counter against the other
card's previous value, producing phantom error/throughput deltas that
could feed false health-state transitions. Replay files recorded
before this change still load (`device` defaults to empty). The
per-port idle tracker got the same (device, port) keying.

### Fixed — metrics server killed long-lived connections every 30s

The HTTP(S) server wrapped each connection's entire lifetime in a 30s
timeout. Keep-alive clients — Prometheus scrapers, and `argus-tui
--attach` polling once per second — had their connections severed
mid-use every 30 seconds, surfacing as intermittent scrape gaps and
the TUI flashing "[disconnected]" (the long-standing "occasional TCP
problems"). Slowloris protection is now per-request
(`header_read_timeout`) and the TLS handshake keeps its own timeout;
established connections are no longer killed while active.

### Fixed — attach-mode TUI ignored the bearer token

`argusd --attach` / `argus-tui` never sent `Authorization`, so
attaching to a token-protected daemon always failed with 401 — while
the 401 error text told operators to set `ARGUS_METRICS_TOKEN`, which
was parsed and then dropped. The attach client now sends the
configured token, fails fast on 4xx instead of retrying, and
normalizes `https://host` / bracketed-IPv6 attach targets correctly.

### Fixed — CLI tooling

- `argus-scheduler`: global options (`--host`, `--port`, `--conf`) are
  now accepted after the subcommand, so `argus-scheduler status --host
  node08` works. `enable` no longer silently no-ops when
  `ARGUS_EXTRA_ARGS=` is absent from argusd.conf (it appends).
  `validate` preserves any pre-existing SLURM node Comment. Drain /
  resume / error counters in `status` sum across label sets.
- `argus-status`: `--token` was broken (the Authorization header was
  word-split into separate curl arguments); curl arguments are now
  passed as an array. RECOVERING nodes are colored and counted in the
  fleet summary. `--watch` survives unreachable nodes under `set -e`.
- `argus-manage-targets`: hardened against the deployed
  `do_verify: command not found` failure class; host/label/path values
  are passed to Python via argv instead of string interpolation;
  non-interactive `add --verify` refuses instead of hanging on read.
- `argus-discover`: new `--enable-slurm` (+ `--ssh-user`, `--ssh-opts`)
  enables SLURM integration on every discovered node over ssh;
  validates per-node and reports per-node success. `/31` and `/32`
  subnets now probe correctly; CIDR input is validated.

### Added — observability completeness for RECOVERING

- `ArgusNodeRecovering` (INFO) Prometheus alert rule for
  `argus_health_state == 3`.
- Fleet Overview "Recent Alerts" severity mapping now matches the
  uppercase severities the agent actually emits (and adds RECOVERING).

### Changed — CI gates actually pass

- Workspace is clean under the CI lint command
  (`clippy -W pedantic -W nursery -D warnings`) and `cargo fmt --check`.
  Numeric-conversion and doc-ceremony pedantic lints are allowed
  crate-wide with documented rationale; ~300 findings fixed by code
  change.
- shellcheck now covers `argus-scheduler`, `argus-status`,
  `argus-preflight`, and `argus-selinux-enable` in CI; all scripts are
  shellcheck-clean.
- Removed a `futures_core::Never` reference (not a dependency) that
  broke compilation on non-Unix targets.

## [0.1.0] — 2026-05-22 (slow-degradation detection)

### Fixed — CQ latency p99 silently dead on real Mellanox kernels

`argus_cq_*` metrics and the TUI "CQ Latency p99 (us)" panel were
showing zero on cpu164. Root cause: the eBPF CQ-jitter kprobes
target a hardcoded list of two function names (`mlx5_ib_post_send`,
`mlx5_ib_poll_cq`). On kernels where those are renamed/inlined,
no kprobe attaches, `completion_count` stays at 0, and
`estimated_p99_ns()` returns 0 forever. The agent logged one INFO
line at startup and proceeded silently with no CQ data.

Three coordinated fixes:

  1. Expanded SUBMIT_CANDIDATES and POLL_CANDIDATES in
     `sources/kallsyms.rs` to cover known kernel variations:
     `mlx5_ib_post_send`, `_mlx5_ib_post_send`, `mlx5r_post_send`,
     `mlx5_ib_post_send_drain`, `rxe_post_send` for submit;
     `mlx5_ib_poll_cq`, `_mlx5_ib_poll_cq`, `mlx5r_poll_cq`,
     `rxe_poll_cq` for poll.

  2. Promoted the "kprobes not available" log from INFO to WARN
     with the exact `grep` command operators should run against
     `/proc/kallsyms` to verify what their kernel exports.

  3. New Prometheus gauges expose attachment status directly:
       argus_ebpf_cq_kprobes_attached   (0|1)
       argus_ebpf_slab_latency_attached (0|1)
     Set once at startup via `set_ebpf_attachment_status()`. An
     operator alerting on `argus_ebpf_cq_kprobes_attached == 0`
     knows immediately that the data path is dead — no log
     grepping required.

  4. TUI: when the `cq_latency_history` contains data but every
     value is zero (the kprobe-off symptom), the panel title now
     reads "CQ Latency p99 (us) — no data (kprobes off?)" instead
     of the misleading silent empty plot.



### Added — Mellanox mlx5 extended counters (Fix A)

Eleven new IB hardware counters are now read on every window from
`/sys/class/infiniband/<mlx5_*>/ports/<n>/hw_counters/`. These are
the slow-degradation indicators NVIDIA / OFED documentation flags
as primary for marginal-link diagnosis on Mellanox hardware:

  local_ack_timeout_err     packet_seq_err
  implied_nak_seq_err       out_of_buffer
  out_of_sequence           req_cqe_error
  resp_cqe_error            roce_adp_retrans
  roce_slow_restart         np_cnp_sent
  rp_cnp_handled

Each emits a per-port `argus_ib_mlx5_<counter>_delta{device,port}`
Prometheus gauge. Aggregate convenience methods on `IbCounterDeltas`:
`mlx5_slow_degradation_signal()` (sum of the four "creep" counters)
and `mlx5_cqe_error_total()` (RDMA work-request error sum).

### Added — Absolute counter values for long-window slope analysis (Fix B)

`HwCounterReader` now caches the latest absolute (cumulative since
boot) value of every counter it reads, exposed via `absolute_counters()`.
The Prometheus exporter publishes them as `argus_ib_counter_total{device,
port,counter}`. External Prometheus queries can now compute:

    rate(argus_ib_counter_total{counter="symbol_error_count"}[24h]) > N

which is the 24-72h slow-creep detection pattern documented by
El-Sayed & Schroeder (DSN 2013, "Reading between the lines of
failure logs") and used by NVIDIA UFM's Health Score. Previously
only per-window deltas were exposed, making long-window trend
analysis impossible.

### Added — Long-window slow-degradation detection rule (Fix C)

New `SlowDegradationRule` (`detection/rules.rs`) maintains a rolling
window of ~1200 samples (≈1 hour at 3s/window) over two signals:

  - Aggregate Mellanox slow-degradation counter (local_ack_timeout
    + packet_seq_err + implied_nak_seq_err + roce_adp_retrans)
  - Standard IB `symbol_error_count` delta

Fires DEGRADED — not CRITICAL — when the rolling mean stays above
the noise threshold for the full window. This is "schedule a
maintenance window," not "drain now." Catastrophic events still
trigger CRITICAL via the other rules.

Memory cost: ~10 KB per rule instance. Cooldown of 1200 windows
between repeat fires prevents alert flooding from sustained
degradation.

### Added — Host-side NIC health (Fix D + E)

New `sources/nic_health.rs` module reads two signals invisible to
IB counters:

  - **PCIe lane state**: compares `current_link_width` vs
    `max_link_width` and `current_link_speed` vs `max_link_speed`
    from `/sys/bus/pci/devices/<bdf>/`. Catches NIC slot, contact,
    or thermal throttling that downgrades the host-NIC bus without
    breaking IB. Exposed as `argus_nic_pcie_current_link_width`,
    `argus_nic_pcie_max_link_width`, `argus_nic_pcie_degraded`.

  - **NIC thermal**: walks `/sys/class/hwmon/*` to find the temp1
    sensor linked to each IB device's PCI parent. Mellanox NICs
    always expose this. Sustained >75°C predicts hardware failure
    hours-to-days in advance per NVIDIA field data. Exposed as
    `argus_nic_temperature_celsius{device}`.

### Changed — ebpf bootstrap logging downgraded INFO → DEBUG

The first-three-windows diagnostic logs in `sources/ebpf.rs`
(`IRQ_COUNTS raw per-cpu values`, `SLAB_STATS summed totals`) were
emitting at INFO. On 80-CPU nodes the IRQ log dumps an 80-element
vector per restart — way too noisy for production. Now DEBUG; set
`ARGUS_LOG_LEVEL=debug` to investigate cold-start behavior.



### Added — operator visibility for "is monitoring alive?"

The cpu164 deployment showed all-zero IB error deltas, which was
correct behaviour on a healthy idle link but indistinguishable from
"sysfs reader is broken." Adding direct evidence the polling loop
is running:

- `argus_hw_counter_polls_total{device,port}` — counter that
  increments once per window per polled IB port. If this stays flat
  across multiple Prometheus scrapes, polling really is broken.
  If it climbs, polling is alive and zero deltas are the truth.
- `argus_hw_counter_last_read_unix_seconds{device,port}` — wall-clock
  timestamp of the most recent sysfs read. `time() - this` is the
  freshness of the counter data.

### Changed — detection rules tightened (false-positive prevention)

Same shape as the ThroughputDropRule fix earlier in this release:
single-signal CRITICAL/DEGRADED firings replaced with stronger gates.

- **`SlabPressureRule`** now requires HARD IB errors (symbol,
  link_downed, link_error_recovery, integrity, remote_physical,
  buffer_overrun) instead of any error. Previously a single soft RoCE
  error coinciding with a slab spike fired DEGRADED. New behaviour
  ignores soft errors and port_rcv/xmit_discards as triggers — those
  are workload-dependent noise.
- **`RisingErrorTrendRule`** now requires both the monotonic-rise
  criterion AND a magnitude floor (`min_magnitude`, default 10).
  Previously a 1 → 2 → 3 rise was enough to fire DEGRADED. The
  consecutive-windows logic catches the trend but doesn't tell you
  whether the absolute count is actionable.

### Changed — systemd unit cleanup for Rocky 8

Moved `ProtectKernelLogs` (systemd 244+), `ProtectClock` (245+),
`ProtectHostname` (241+), and `ProtectProc` (247+) out of the default
unit and into a separately-shipped drop-in at
`/usr/share/argus/systemd/hardening-modern.conf`. Rocky 8 ships
systemd 239 which parses these as "Unknown lvalue" and emits warnings
on every daemon-reload. Sites on modern systemd opt in by copying the
drop-in into `/etc/systemd/system/argusd.service.d/`.

### Added — scheduler audit log rotation

`/etc/logrotate.d/argus` now shipped with the RPM. Weekly rotation,
12 generations kept, 50 MB max per file, gzipped after rotation.
Uses `copytruncate` so argusd doesn't need to handle SIGHUP-style
log rotation. Previously the audit log grew unbounded.



### Changed — ThroughputDropRule requires corroborating impairment signal

**Bug:** the rule fired CRITICAL on any ≥80% drop from EWMA baseline,
regardless of context. On the user-reported `cpu164` (academic HPC
node, idle between jobs), the rule fired immediately after each
workload finished because throughput went from ~161 to 0 with no
hard errors, no link events, nothing else wrong with the node.

This is the classic single-signal failure-detector anti-pattern
documented in network-monitoring research (Mahimkar et al. SIGCOMM
2009; Bertier et al. DSN 2002; Google SRE book §6).

**Fix:** the rule now requires at least one corroborating impairment
signal in the same window before firing at all:

- any hard IB error counter incremented (`total_hard_error_delta > 0`)
- `link_error_recovery_delta > 0` (the cable-failure predictor)
- `link_downed_delta > 0` (link physically down)
- `port_xmit_wait_delta > 0` (credit stall / upstream congestion)
- `cq_jitter.stall_count > 0` (driver or NIC stuck)

Without corroboration the rule stays silent — other rules
(`RdmaLinkDegradationRule`, `RisingErrorTrendRule`, `CqJitterRule`,
etc.) still catch actual-impairment cases independently.

The alert message now cites the specific corroborating counters so
operators can immediately see WHY the rule fired, not just THAT it
fired.

Five new unit tests cover the four corroboration paths, the
quiet-idle case, and the partial-drop+corroboration → Degraded
case. Tested via `cargo test detection::rules`.

### Fixed — eBPF artifact installed to wrong path on x86_64 (libdir mismatch)

`packaging/argus.spec` installed the eBPF object to `%{_libdir}/argus/`
which on x86_64 RHEL/Rocky is `/usr/lib64/argus/`. The shipped
`/etc/argus/argusd.conf` hardcoded `ARGUS_EBPF_PATH=/usr/lib/argus/argus-ebpf`,
so argusd looked in the wrong place and crash-looped with
`Error: eBPF artifact not found: /usr/lib/argus/argus-ebpf`.

eBPF objects target `bpfel-unknown-none` and are not host-CPU-specific,
so `/usr/lib/argus/` is the correct location regardless of arch.
Spec now installs there explicitly; install.sh already used the same
path. Existing installs can patch the conf to point at the actual
location (`sed -i 's|/usr/lib/argus/argus-ebpf|/usr/lib64/argus/argus-ebpf|'
/etc/argus/argusd.conf`) until they upgrade to a new RPM build.



### Changed — SELinux is now opt-in post-install (no separate RPM)

The argus-selinux subpackage is **removed**. The policy source files
(argus.te / .fc / .if) still ship — they now install into the main
argus RPM at `/usr/share/argus/selinux/`. Loading the policy is a
deliberate post-install step:

    sudo argus-selinux-enable           # build + load + relabel
    sudo argus-selinux-enable --status  # check
    sudo argus-selinux-enable --disable # unload

Rationale: mirrors ARGUS's SLURM pattern. The integration code is
always shipped, but enabling it is a site decision. Imposing a
selinux-policy-base `Requires:` (as the old subpackage did) caused
real damage on hosts running SELinux Disabled — dnf pulled in
~13 MB of selinux-policy-minimum that the host couldn't use, plus
rpm-plugin-selinux which then wedged every subsequent dnf transaction.

Net effect for sites:

  - SELinux Disabled  → install argus, done. No SELinux touched.
  - SELinux Permissive → install argus, optionally run argus-selinux-enable.
  - SELinux Enforcing  → install argus + dnf install selinux-policy-devel,
    then argus-selinux-enable. Same outcome as the old subpackage but
    without the dnf cascade surprises.

The Ansible install role now drives argus-selinux-enable behind
`argus_install_selinux: true` instead of installing a second RPM.



### Added — Pre-built RPM via GitHub release

- `.github/workflows/release.yml` builds a Rocky 8 RPM (and the
  optional argus-selinux subpackage) inside the same toolchain
  container local builds use, then attaches the RPMs and SHA-256
  attestations to the GitHub release for the tag that was pushed.
  Triggers on `v*.*.*` tags and on manual workflow_dispatch.
- Workflow also pushes the build container to
  `ghcr.io/<owner>/argus-build:<tag>` so sites that DO want
  reproducible local builds can `apptainer pull` it instead of
  running `apptainer build --fakeroot` (which is disabled at most
  HPC sites).
- Release notes now include the exact `dnf install -y <url>` one-liner
  the operator can paste, plus the SHA-256 verification command.
- README and the production runbook lead with "Path 0 — install the
  published RPM" so sites that can't / don't want to build locally
  get the fastest path first.

### Added — HPC-friendly build paths (no bare-metal toolchain)

- **Apptainer build container.** `deploy/container/argus-build.def`
  defines a Rocky 8 SIF with pinned Rust 1.83 + nightly 2025-01-15 +
  bpf-linker 0.9.13 + LLVM 17. Build host needs only `apptainer`;
  nothing else gets installed bare-metal. Rootless via `--fakeroot`.
- **Podman / Docker fallback.**
  `deploy/container/Containerfile.build` produces an equivalent image
  for sites that have a container runtime but not Apptainer.
- **Spack package + environment.** `deploy/spack/packages/argus/package.py`
  and `deploy/spack/spack.yaml` let Spack-managed sites get build deps
  as Lmod modules and optionally install ARGUS itself via Spack.
- **`scripts/build-rpm.sh --apptainer / --container [podman|docker]`** —
  one-command wrapper that builds the image if missing, runs the build,
  and drops RPMs into `./out/`.
- **`docs/hpc-build.md`** — guide comparing Apptainer / Spack /
  Podman / bare-metal build paths and when to use each.

### Added — RHEL 8 / Rocky 8 first-class support

- Default systemd unit now grants `CAP_SYS_ADMIN` (the only cap RHEL 8
  systemd 239 reliably understands for BPF access). This works
  unchanged on RHEL 8.5+ stock kernels (kernel `4.18.0-348.*` and
  later — including the user-reported `4.18.0-553.89.1.el8_10`) as
  well as on modern kernels.
- Fine-grained `CAP_BPF` + `CAP_PERFMON` drop-in shipped separately at
  `/usr/share/argus/systemd/modern-caps.conf` and auto-activated by
  the install scripts on non-RHEL-8 hosts running kernel ≥ 5.8.
  Ansible exposes the same logic via `argus_force_modern_caps`.
- `argus-agent/src/security.rs::drop_privileges` now keeps whichever
  of `{CAP_BPF, CAP_SYS_ADMIN}` is actually held, plus
  `CAP_DAC_READ_SEARCH`, `CAP_PERFMON`, `CAP_SYSLOG` when present.
  Previous behaviour kept only `CAP_BPF` — on RHEL 8 stock where the
  unit holds `CAP_SYS_ADMIN`, that stranded the agent with no caps
  after init, breaking ongoing BPF map reads.
- `scripts/argus-preflight` now distinguishes RHEL 8.5+ (`.el8` +
  kernel revision ≥ 348) as OK, RHEL 8.4 and older as WARN with
  remediation, and RHEL 9 as OK. The previous policy of marking 4.18
  as FAIL was wrong.
- `scripts/argus-preflight` downgrades the BTF-missing check from
  FAIL to WARN — the agent ships compiled-in struct offsets covering
  RHEL 8 in `argus-agent/src/sources/kallsyms.rs`, so BTF improves
  CO-RE accuracy but is not strictly required.
- SELinux policy now includes `sys_admin` in the capability class so
  the fallback path works under Enforcing mode.
- RPM spec drops the bogus `Requires: kernel >= 5.4` line and stages
  the modern-caps drop-in under `/usr/share/argus/systemd/`.

### Notes for upgrades from prior 0.1.0 builds

- After upgrading, restart argusd. Existing hosts running pre-fix
  builds may have leaked privileges (kept fewer caps than they should
  have). The new drop_privileges path logs the keep-list explicitly
  in the journal; check with:
  `journalctl -u argusd | grep "post-drop keep-list"`

## [0.1.0-rc1] — 2026-05-20

First production release. Target environment is Rocky Linux 8 / RHEL 8 HPC
clusters running InfiniBand, RoCEv2, or Soft-RoCE fabrics.

### Added — agent

- **IB fabric idle visibility.** New per-port idle tracker surfaces
  `argus_ib_port_idle_seconds{device,port}`, `argus_ib_fabric_idle`, and
  `argus_ib_max_idle_seconds` gauges. The TUI header gains an "IB: passive
  (Ns idle)" indicator. Hardware error counters keep firing regardless of
  idle state — passive monitoring of an idle link is still real monitoring.
- New `IbPortIdle` struct on `AggregatedMetrics` and `StatusSnapshot` so
  `/status` carries the per-port idle list to TUI attach clients.

### Added — deployment

- `scripts/argus-preflight` — Rocky 8 readiness checker (kernel, BTF, IB
  stack, SELinux, firewalld, NTP, capabilities). Outputs human-readable
  or `--json`.
- `scripts/build-rpm.sh` — wraps cargo + rpmbuild, with optional `--mock`
  chroot build and `--sign` GPG signing.
- `deploy/selinux/` — argus.te / .fc / .if policy module plus Makefile.
  Loaded by the optional `argus-selinux` RPM subpackage; supports
  SELinux Enforcing on Rocky 8.
- `deploy/ansible/` — bootstrap playbook (preflight, install, firewalld,
  service, verify roles) with example inventory + group_vars. Idempotent
  and tag-runnable.
- `packaging/argus.spec` updated for Rocky 8: `Requires: kernel >= 5.4`,
  `chrony`, optional `argus-selinux` subpackage with its own `%post` that
  loads the policy module and relabels installed paths.

### Added — observability

- Alertmanager `email_configs` template with critical/digest routing,
  per-severity inhibits, and SMTP relay knobs.
- Alert rules grew `summary`/`description`/`runbook` annotations so email
  bodies render usefully.
- New informational `ArgusFabricIdleSanityCheck` rule (idle >24h).
- `deploy/observability/templates/email.tmpl` — Go template for
  subject + plain-text + HTML email bodies, color-coded by severity.
- `deploy/zabbix/argus_template.yaml` — Zabbix 6.x/7.x HTTP-agent
  template with per-port discovery, triggers, and value maps. No
  zabbix_agentd shim required.

### Added — docs

- `docs/production-deployment.md` — operator runbook (prereqs,
  install paths, config cookbook, upgrade, rollback, failure modes).
- `docs/troubleshooting.md` — first-ten-things-to-check for argusd
  triage.
- `docs/email-setup.md` — SMTP relay configuration walkthrough.
- `docs/zabbix-integration.md` — site-admin guide.

### Changed

- `Pipeline::finalize_idle_window` is the new per-window hook the main
  loop calls between `evaluate()` and `reset_window()` so idle state
  rides along into the snapshot.
- `install.sh` calls `argus-preflight` upfront and installs the
  SELinux module when present.

### Notes for upgrades

- This is the first tagged release; there is no upgrade path to define.
- The `AggregatedMetrics` JSON gained the optional `ib_port_idle` field
  (`#[serde(default)]`), so existing replay scenario files load without
  modification.
