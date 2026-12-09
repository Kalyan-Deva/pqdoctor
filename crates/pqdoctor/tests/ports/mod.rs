//! Ports for tests that write a port into a config before anything listens on it. A port from
//! `bind(…:0)` is from the OS's ephemeral range: once that socket is closed, a parallel test's own
//! `bind(…:0)` (or an outgoing connection) can be given the same port before the config's listener
//! binds it ("Address already in use", seen on Kali 2026-12-06). These come from 20000–31999,
//! below the ephemeral range on Linux (32768+), Windows and macOS (49152+), one at a time per test
//! process, each checked free when handed out.
#![allow(dead_code)]

use std::sync::atomic::{AtomicU16, Ordering};

const LOW: u16 = 20000;
const SPAN: u16 = 12000;

fn next() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    // A different start per process, so test binaries run one after another don't reuse the same
    // ports while the last one's sockets are still in TIME_WAIT.
    static START: std::sync::OnceLock<u16> = std::sync::OnceLock::new();
    let start = *START.get_or_init(|| (std::process::id() as u16).wrapping_mul(7919) % SPAN);
    LOW + (start + NEXT.fetch_add(1, Ordering::Relaxed)) % SPAN
}

/// A port free for both TCP and UDP on 127.0.0.1 right now, and given to no other test here.
fn free(check: impl Fn(u16) -> bool) -> u16 {
    for _ in 0..SPAN {
        let p = next();
        if check(p) {
            return p;
        }
    }
    panic!("no free test port in {LOW}..{}", LOW + SPAN)
}

pub fn tcp() -> u16 {
    free(|p| std::net::TcpListener::bind(("127.0.0.1", p)).is_ok())
}

pub fn udp() -> u16 {
    free(|p| std::net::UdpSocket::bind(("127.0.0.1", p)).is_ok())
}

/// Free for TCP and UDP both (a QUIC listener next to a TCP one on the same port).
pub fn both() -> u16 {
    free(|p| std::net::TcpListener::bind(("127.0.0.1", p)).is_ok() && std::net::UdpSocket::bind(("127.0.0.1", p)).is_ok())
}
