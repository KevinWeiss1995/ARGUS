//! Regression tests that drive the whole pipeline with synthetic sysfs
//! counter series, one absolute counter reading per window, the same way
//! live mode feeds it. Each test pins down a failure found in review.

use argus_agent::capabilities::FabricEnv;
use argus_agent::config::DetectionConfig;
use argus_agent::pipeline::Pipeline;
use argus_common::{Alert, ArgusEvent, HardwareCounter, HardwareCounterEvent, HealthState};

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
