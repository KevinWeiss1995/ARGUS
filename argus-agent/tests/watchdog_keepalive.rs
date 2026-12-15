//! The systemd unit sets `WatchdogSec=`, so the agent must send `WATCHDOG=1`
//! keepalives or systemd aborts it at every timeout.
//!
//! This starts the real binary with the environment systemd would give it and
//! checks that keepalives keep arriving on the notify socket.

#![cfg(unix)]

use std::os::unix::net::UnixDatagram;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Kills the agent when the test ends, pass or fail.
struct Agent(Child);

impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn agent_sends_watchdog_keepalives() {
    let dir = tempfile::tempdir().unwrap();
    let socket_path = dir.path().join("notify");
    let notify = UnixDatagram::bind(&socket_path).unwrap();
    notify
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();

    // An empty config file keeps the test independent of /etc/argus on the
    // host; env_clear keeps it independent of ARGUS_* variables.
    let config_path = dir.path().join("argusd.toml");
    std::fs::write(&config_path, "").unwrap();

    let child = Command::new(env!("CARGO_BIN_EXE_argus-agent"))
        .arg("--mode")
        .arg("mock")
        .arg("--config")
        .arg(&config_path)
        .env_clear()
        .env("NOTIFY_SOCKET", &socket_path)
        // 400 ms timeout: a keepalive is due every 200 ms.
        .env("WATCHDOG_USEC", "400000")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("failed to start argus-agent");
    let mut agent = Agent(child);

    // Three keepalives prove the agent keeps pinging, not just once at start.
    let started = Instant::now();
    let mut buf = [0u8; 64];
    for n in 1..=3 {
        let len = notify.recv(&mut buf).unwrap_or_else(|e| {
            let status = agent.0.try_wait();
            panic!(
                "no keepalive #{n} after {:?}: {e} (agent status: {status:?})",
                started.elapsed()
            )
        });
        assert_eq!(&buf[..len], b"WATCHDOG=1", "keepalive #{n}");
    }

    assert!(
        agent.0.try_wait().unwrap().is_none(),
        "agent exited while it should still be running"
    );
}
