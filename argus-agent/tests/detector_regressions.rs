//! Regression tests that drive the whole pipeline with synthetic sysfs
//! counter series, one absolute counter reading per window, the same way
//! live mode feeds it. Each test documents a failure found in review
//! (see CHANGE.txt at the repo root).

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

/// Feed one absolute counter reading for port 1.
fn read_counter(p: &mut Pipeline, counter: HardwareCounter) {
    p.ingest(&ArgusEvent::HardwareCounter(HardwareCounterEvent {
        timestamp_ns: 1,
        port_num: 1,
        counter,
    }));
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

// CHANGE.txt #1: a job that ends cleanly must not look like a fault.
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

// CHANGE.txt #1, other direction: a traffic collapse that comes with errors
// is still reported.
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
