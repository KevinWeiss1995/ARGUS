//! systemd watchdog keepalive.
//!
//! `deploy/argusd.service` sets `WatchdogSec=`. systemd then expects the main
//! process to send `WATCHDOG=1` to the socket named in `$NOTIFY_SOCKET` at
//! least once per timeout, and aborts the service if it does not.
//!
//! [`Watchdog::ping`] is called from the main sampling loop, so a ping means
//! "the loop that reads counters is still turning". It sends at most one
//! datagram per half timeout, which is the interval systemd recommends.
//!
//! Outside systemd (no `$NOTIFY_SOCKET`), or when the unit has no
//! `WatchdogSec=` (no `$WATCHDOG_USEC`), everything here does nothing.

use std::time::{Duration, Instant};

const KEEPALIVE: &[u8] = b"WATCHDOG=1";

/// Sends watchdog keepalives to systemd. Cheap to call on every loop turn.
pub struct Watchdog {
    link: Option<Link>,
    interval: Duration,
    last_ping: Option<Instant>,
    failing: bool,
}

impl Watchdog {
    /// Build from the environment systemd gives a service that has
    /// `WatchdogSec=` set. Returns a disabled watchdog in any other case.
    #[must_use]
    pub fn from_env() -> Self {
        let socket = std::env::var("NOTIFY_SOCKET").ok();
        let usec = std::env::var("WATCHDOG_USEC").ok();
        let pid = std::env::var("WATCHDOG_PID").ok();

        match parse_env(
            socket.as_deref(),
            usec.as_deref(),
            pid.as_deref(),
            std::process::id(),
        ) {
            Some((socket, timeout)) => {
                let watchdog = Self::new(&socket, timeout);
                if watchdog.is_enabled() {
                    tracing::info!(
                        component = "agent",
                        timeout_secs = timeout.as_secs_f64(),
                        "systemd watchdog enabled"
                    );
                }
                watchdog
            }
            None => Self::disabled(),
        }
    }

    /// Watchdog that pings `socket` so that systemd's `timeout` is never
    /// reached. `socket` is a filesystem path, or `@name` for a Linux
    /// abstract socket, as in `$NOTIFY_SOCKET`.
    #[must_use]
    pub fn new(socket: &str, timeout: Duration) -> Self {
        let link = match Link::open(socket) {
            Ok(link) => Some(link),
            Err(e) => {
                tracing::warn!(
                    component = "agent",
                    socket,
                    error = %e,
                    "systemd watchdog requested but the notify socket is unusable"
                );
                None
            }
        };
        Self {
            link,
            interval: timeout / 2,
            last_ping: None,
            failing: false,
        }
    }

    /// Watchdog that never sends anything.
    #[must_use]
    pub const fn disabled() -> Self {
        Self {
            link: None,
            interval: Duration::ZERO,
            last_ping: None,
            failing: false,
        }
    }

    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.link.is_some()
    }

    /// Tell systemd the main loop is alive. Sends only when half the timeout
    /// has passed since the last keepalive; otherwise returns immediately.
    /// Never blocks and never fails the caller.
    pub fn ping(&mut self) {
        let Some(link) = &self.link else {
            return;
        };
        if let Some(last) = self.last_ping {
            if last.elapsed() < self.interval {
                return;
            }
        }
        match link.send(KEEPALIVE) {
            Ok(()) => {
                self.last_ping = Some(Instant::now());
                self.failing = false;
            }
            Err(e) => {
                // Retried on the next call. Log once per failure streak.
                if !self.failing {
                    tracing::warn!(
                        component = "agent",
                        error = %e,
                        "failed to send systemd watchdog keepalive"
                    );
                    self.failing = true;
                }
            }
        }
    }
}

/// Decide from the three systemd variables whether a watchdog applies to
/// this process, and with which socket and timeout.
fn parse_env(
    notify_socket: Option<&str>,
    watchdog_usec: Option<&str>,
    watchdog_pid: Option<&str>,
    own_pid: u32,
) -> Option<(String, Duration)> {
    let socket = notify_socket.filter(|s| !s.is_empty())?;
    let usec: u64 = watchdog_usec?.trim().parse().ok()?;
    if usec == 0 {
        return None;
    }
    // WATCHDOG_PID names the process the watchdog is meant for. If it is set
    // and is not us, the variables were inherited from a parent service.
    if let Some(pid) = watchdog_pid {
        if pid.trim().parse::<u32>().ok() != Some(own_pid) {
            return None;
        }
    }
    Some((socket.to_string(), Duration::from_micros(usec)))
}

#[cfg(unix)]
struct Link {
    socket: std::os::unix::net::UnixDatagram,
    addr: std::os::unix::net::SocketAddr,
}

#[cfg(unix)]
impl Link {
    fn open(target: &str) -> std::io::Result<Self> {
        let addr = match target.strip_prefix('@') {
            Some(name) => abstract_addr(name)?,
            None => std::os::unix::net::SocketAddr::from_pathname(target)?,
        };
        let socket = std::os::unix::net::UnixDatagram::unbound()?;
        // The sampling loop must never stall on the watchdog.
        socket.set_nonblocking(true)?;
        Ok(Self { socket, addr })
    }

    fn send(&self, msg: &[u8]) -> std::io::Result<()> {
        self.socket.send_to_addr(msg, &self.addr).map(|_| ())
    }
}

#[cfg(target_os = "linux")]
fn abstract_addr(name: &str) -> std::io::Result<std::os::unix::net::SocketAddr> {
    use std::os::linux::net::SocketAddrExt;
    std::os::unix::net::SocketAddr::from_abstract_name(name)
}

#[cfg(all(unix, not(target_os = "linux")))]
fn abstract_addr(_name: &str) -> std::io::Result<std::os::unix::net::SocketAddr> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "abstract sockets are Linux-only",
    ))
}

/// systemd does not exist off Unix; the watchdog is always disabled there.
#[cfg(not(unix))]
struct Link;

#[cfg(not(unix))]
impl Link {
    fn open(_target: &str) -> std::io::Result<Self> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "systemd notify socket is Unix-only",
        ))
    }

    fn send(&self, _msg: &[u8]) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_env_needs_socket_and_timeout() {
        assert!(parse_env(None, Some("120000000"), None, 7).is_none());
        assert!(parse_env(Some(""), Some("120000000"), None, 7).is_none());
        assert!(parse_env(Some("/run/systemd/notify"), None, None, 7).is_none());
        assert!(parse_env(Some("/run/systemd/notify"), Some("0"), None, 7).is_none());
        assert!(parse_env(Some("/run/systemd/notify"), Some("soon"), None, 7).is_none());
    }

    #[test]
    fn parse_env_reads_timeout() {
        let (socket, timeout) =
            parse_env(Some("/run/systemd/notify"), Some("120000000"), None, 7).unwrap();
        assert_eq!(socket, "/run/systemd/notify");
        assert_eq!(timeout, Duration::from_secs(120));
    }

    #[test]
    fn parse_env_honours_watchdog_pid() {
        let s = Some("/run/systemd/notify");
        let t = Some("120000000");
        assert!(parse_env(s, t, Some("7"), 7).is_some());
        assert!(parse_env(s, t, Some("8"), 7).is_none());
        assert!(parse_env(s, t, Some("junk"), 7).is_none());
    }

    #[test]
    fn disabled_watchdog_does_nothing() {
        let mut w = Watchdog::disabled();
        assert!(!w.is_enabled());
        w.ping();
    }

    #[cfg(unix)]
    mod unix {
        use super::super::*;
        use std::os::unix::net::UnixDatagram;

        /// Datagrams waiting on `rx`, without blocking.
        fn drain(rx: &UnixDatagram) -> Vec<Vec<u8>> {
            rx.set_nonblocking(true).unwrap();
            let mut out = Vec::new();
            let mut buf = [0u8; 64];
            while let Ok(n) = rx.recv(&mut buf) {
                out.push(buf[..n].to_vec());
            }
            out
        }

        #[test]
        fn ping_sends_keepalive_to_path_socket() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("notify");
            let rx = UnixDatagram::bind(&path).unwrap();

            let mut w = Watchdog::new(path.to_str().unwrap(), Duration::from_secs(120));
            assert!(w.is_enabled());
            w.ping();

            assert_eq!(drain(&rx), vec![b"WATCHDOG=1".to_vec()]);
        }

        #[test]
        fn ping_is_limited_to_one_per_half_timeout() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("notify");
            let rx = UnixDatagram::bind(&path).unwrap();

            let mut w = Watchdog::new(path.to_str().unwrap(), Duration::from_secs(3600));
            for _ in 0..50 {
                w.ping();
            }
            assert_eq!(drain(&rx).len(), 1);
        }

        #[test]
        fn ping_repeats_after_half_timeout() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("notify");
            let rx = UnixDatagram::bind(&path).unwrap();

            // Timeout 100 ms: a keepalive is due every 50 ms.
            let mut w = Watchdog::new(path.to_str().unwrap(), Duration::from_millis(100));
            w.ping();
            std::thread::sleep(Duration::from_millis(80));
            w.ping();
            assert_eq!(drain(&rx).len(), 2);
        }

        #[test]
        fn missing_socket_is_retried_not_fatal() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("notify");

            // Nothing is listening yet: ping fails quietly.
            let mut w = Watchdog::new(path.to_str().unwrap(), Duration::from_secs(3600));
            w.ping();
            w.ping();

            // Listener appears: the very next ping goes through, because a
            // failed send does not start the rate-limit interval.
            let rx = UnixDatagram::bind(&path).unwrap();
            w.ping();
            assert_eq!(drain(&rx).len(), 1);
        }

        #[cfg(target_os = "linux")]
        #[test]
        fn ping_sends_keepalive_to_abstract_socket() {
            use std::os::linux::net::SocketAddrExt;
            use std::os::unix::net::SocketAddr;

            let name = format!("argus-watchdog-test-{}", std::process::id());
            let addr = SocketAddr::from_abstract_name(&name).unwrap();
            let rx = UnixDatagram::bind_addr(&addr).unwrap();

            let mut w = Watchdog::new(&format!("@{name}"), Duration::from_secs(120));
            assert!(w.is_enabled());
            w.ping();

            assert_eq!(drain(&rx), vec![b"WATCHDOG=1".to_vec()]);
        }
    }
}
