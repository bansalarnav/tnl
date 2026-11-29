//! Socket settings and error classification shared by relays and nodes.

use std::{error::Error, io, time::Duration};

use socket2::{SockRef, TcpKeepalive};
use tokio::net::{TcpListener, TcpStream};

const TCP_KEEPALIVE_IDLE: Duration = Duration::from_secs(30);
const TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
const TCP_KEEPALIVE_RETRIES: u32 = 3;

/// Minimum CUBIC/Reno `tcpi_snd_ssthresh` (in MSS segments) considered healthy
/// enough to recycle a data transport onto the front of the LIFO pool.
///
/// Unscarred Linux sockets report `0x7fffffff` (`i32::MAX`) until their first
/// loss event. During high-concurrency WAN bursts, competing flows can crush
/// `ssthresh` down to ~10–150 segments; recycling such sockets causes later
/// single-stream transfers to exit slow start prematurely and crawl in
/// congestion avoidance for tens of seconds.
#[cfg(any(target_os = "linux", test))]
const MIN_RECYCLABLE_SSTHRESH: u32 = 384;

/// Target soft `RLIMIT_NOFILE` limit when raising file descriptor headroom on
/// Unix platforms (clamped to the process hard limit).
#[cfg(unix)]
const TARGET_NOFILE_LIMIT: u64 = 524_288;

fn keepalive_params() -> TcpKeepalive {
    TcpKeepalive::new()
        .with_time(TCP_KEEPALIVE_IDLE)
        .with_interval(TCP_KEEPALIVE_INTERVAL)
        .with_retries(TCP_KEEPALIVE_RETRIES)
}

/// Applies `TCP_NODELAY` and TCP keepalive to `listener` so accepted sockets
/// inherit them on platforms that support inheritance (such as Linux), avoiding
/// per-connection `setsockopt` syscalls.
///
/// Returns `(nodelay_inherited, keepalive_inherited)`.
pub fn configure_tcp_listener(listener: &TcpListener) -> (bool, bool) {
    let sock = SockRef::from(listener);
    let nodelay = sock.set_tcp_nodelay(true).is_ok();
    let keepalive = sock.set_tcp_keepalive(&keepalive_params()).is_ok();
    (nodelay, keepalive)
}

/// Disables Nagle's algorithm and enables TCP keepalive.
pub fn configure_tcp_stream(stream: &TcpStream) -> io::Result<()> {
    stream.set_nodelay(true)?;
    configure_tcp_keepalive(stream)
}

/// Enables TCP keepalive on `stream`.
pub fn configure_tcp_keepalive(stream: &TcpStream) -> io::Result<()> {
    SockRef::from(stream).set_tcp_keepalive(&keepalive_params())
}

#[cfg(any(target_os = "linux", test))]
#[inline]
fn ssthresh_is_scarred(snd_ssthresh: u32) -> bool {
    snd_ssthresh > 0 && snd_ssthresh < MIN_RECYCLABLE_SSTHRESH
}

/// Returns whether the kernel TCP congestion state on `stream` has been
/// scarred by packet loss (a low `tcpi_snd_ssthresh`) such that recycling it
/// into the LIFO idle pool would throttle subsequent visitors.
#[cfg(target_os = "linux")]
pub fn is_tcp_congestion_scarred(stream: &TcpStream) -> bool {
    use std::{mem, os::fd::AsRawFd};

    let mut info: libc::tcp_info = unsafe { mem::zeroed() };
    let mut len = mem::size_of::<libc::tcp_info>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            (&raw mut info).cast(),
            &raw mut len,
        )
    };
    if rc != 0 || (len as usize) < mem::offset_of!(libc::tcp_info, tcpi_snd_ssthresh) + 4 {
        return false;
    }
    ssthresh_is_scarred(info.tcpi_snd_ssthresh)
}

/// Non-Linux fallback: always allow recycling.
#[cfg(not(target_os = "linux"))]
pub fn is_tcp_congestion_scarred(_stream: &TcpStream) -> bool {
    false
}

/// Raises the process soft `RLIMIT_NOFILE` limit up to `min(hard, 524_288)` on
/// Unix so high-concurrency bursts do not hit a low default (e.g. 1024).
///
/// Returns `Some((previous, current))` when the soft limit was increased.
#[cfg(unix)]
pub fn raise_nofile_limit() -> Option<(u64, u64)> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit) } != 0 {
        return None;
    }
    let previous = limit.rlim_cur;
    let target = limit.rlim_max.min(TARGET_NOFILE_LIMIT);
    if target <= previous {
        return None;
    }
    limit.rlim_cur = target;
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const limit) } != 0 {
        return None;
    }
    Some((previous, target))
}

#[cfg(not(unix))]
pub fn raise_nofile_limit() -> Option<(u64, u64)> {
    None
}

/// Returns whether `error` or any of its sources is an ordinary disconnect or
/// a peer speaking garbage TLS, which is not worth logging.
pub fn is_routine_disconnect(error: &(dyn Error + 'static)) -> bool {
    let mut cause = Some(error);
    while let Some(error) = cause {
        if is_routine_cause(error) {
            return true;
        }
        cause = error.source();
    }
    false
}

fn is_routine_cause(cause: &(dyn Error + 'static)) -> bool {
    if let Some(error) = cause.downcast_ref::<io::Error>() {
        return matches!(
            error.kind(),
            io::ErrorKind::UnexpectedEof
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::BrokenPipe
        );
    }
    cause.downcast_ref::<rustls::Error>().is_some_and(|error| {
        matches!(
            error,
            rustls::Error::InappropriateMessage { .. }
                | rustls::Error::InappropriateHandshakeMessage { .. }
                | rustls::Error::InvalidMessage(_)
                | rustls::Error::PeerIncompatible(_)
                | rustls::Error::PeerMisbehaved(_)
                | rustls::Error::AlertReceived(_)
                | rustls::Error::NoApplicationProtocol
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_ssthresh_scarring() {
        assert!(!ssthresh_is_scarred(0));
        assert!(!ssthresh_is_scarred(i32::MAX as u32));
        assert!(!ssthresh_is_scarred(MIN_RECYCLABLE_SSTHRESH));
        assert!(!ssthresh_is_scarred(1024));
        assert!(ssthresh_is_scarred(11));
        assert!(ssthresh_is_scarred(63));
        assert!(ssthresh_is_scarred(MIN_RECYCLABLE_SSTHRESH - 1));
    }

    #[tokio::test]
    async fn fresh_loopback_socket_is_not_congestion_scarred() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (client, server) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let client = client.unwrap();
        let (server, _) = server.unwrap();
        assert!(!is_tcp_congestion_scarred(&client));
        assert!(!is_tcp_congestion_scarred(&server));
    }
}
