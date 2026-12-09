//! `--resumption`: does a resumed session keep post-quantum key exchange? `--ticket-lineage N`:
//! the same along a chain of N resumptions, each with a ticket from the connection before.
//!
//! TLS 1.3 resumption with a ticket (PSK) still runs a key exchange in psk_dhe_ke mode, and the
//! server picks its group again. A server can be post-quantum on a full handshake and resume on
//! X25519. This makes complete handshakes with the confirmation's stack (rustls + aws-lc-rs):
//! 1. a full handshake, then a short read for the server's NewSessionTicket messages;
//! 2. connections that each offer the newest ticket held, with key shares for X25519MLKEM768 and
//!    X25519, and read the tickets the server sends on them.
//!
//! **Lineage.** A resumed connection's keys come from both its own key exchange and the PSK, which
//! comes from the secrets of the connection that issued the ticket (RFC 8446 §7.1: the early secret
//! is extracted from the PSK, and the handshake secret from that and the new (EC)DHE). A recording
//! of a resumed X25519 connection is therefore still protected when the connection its ticket came
//! from was (its own group post-quantum, or its own ticket from such a connection, and so on back to
//! the full handshake). Two things cut that: the server's ticket keys (a ticket carries the PSK
//! encrypted under them, or points to it in the server's cache; if they leak, only the connection's
//! own key exchange is left), and 0-RTT early data, which is encrypted from the PSK alone. rustls
//! offers psk_dhe_ke only, so a resumption with no key exchange (psk_ke) can't happen here and isn't
//! tested. rustls keeps a ticket's bytes and lifetime private, so tickets are told apart by the
//! connection that received them. The verdict is never changed.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ResumeOutcome {
    /// Resumed, on a post-quantum group.
    ResumedPq,
    /// Resumed, on a classical group while the full handshake was post-quantum: the downgrade.
    ResumedClassical,
    /// Resumed, classical both times.
    ResumedBothClassical,
    /// A ticket was offered but the server ran a full handshake.
    NotResumed,
    /// No ticket arrived: every visit is a full handshake.
    NoTicket,
    Failed,
}

/// One connection of the chain: 0 is the full handshake.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Link {
    pub n: usize,
    pub resumed: bool,
    pub group: Option<String>,
    /// The ticket offered (tickets are numbered in the order they arrived).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<usize>,
    /// The connection that ticket came from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<usize>,
    /// Tickets the server sent on this connection.
    pub issued: Vec<usize>,
    /// One of them allows 0-RTT early data.
    pub early_data: bool,
    /// Protected by lineage: its own group is post-quantum, or it resumed a ticket from a protected
    /// connection.
    pub protected: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Resumption {
    pub outcome: ResumeOutcome,
    /// The full handshake's group.
    pub first_group: Option<String>,
    /// NewSessionTicket messages received after the full handshake.
    pub tickets: usize,
    pub resumed: bool,
    pub resumed_group: Option<String>,
    pub stack: String,
    pub note: String,
    pub ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Every connection made, the full handshake first (`--ticket-lineage`: more than two).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<Link>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub lineage_note: String,
}

fn is_pq(g: Option<&str>) -> bool {
    g.is_some_and(|g| g.contains("MLKEM"))
}

/// The outcome and note from what the first two handshakes showed.
pub fn read(first: Option<&str>, tickets: usize, resumed: bool, second: Option<&str>) -> (ResumeOutcome, String) {
    if tickets == 0 {
        return (ResumeOutcome::NoTicket, "the server sent no session ticket, so every visit is a full handshake (no resumption to check)".into());
    }
    if !resumed {
        return (ResumeOutcome::NotResumed, format!("the server sent {tickets} ticket(s) but ran a full handshake when one was offered"));
    }
    let g = second.unwrap_or("no group");
    match (is_pq(first), is_pq(second)) {
        (_, true) => (ResumeOutcome::ResumedPq, format!("a resumed session keeps post-quantum key exchange ({g})")),
        (true, false) => (ResumeOutcome::ResumedClassical, format!("post-quantum on a full handshake, but a resumed session uses {g}: a returning visitor's own key exchange is classical. Its keys still depend on the full handshake's secret through the ticket, so a recording stays protected unless the server's ticket keys leak; then only {g} stands")),
        (false, false) => (ResumeOutcome::ResumedBothClassical, format!("resumed on {g}, classical like the full handshake")),
    }
}

/// Fills in each link's `protected` (in order: a parent always comes before its child) and says
/// what the chain shows.
pub fn read_lineage(links: &mut [Link]) -> String {
    for i in 0..links.len() {
        let parent_ok = links[i].resumed && links[i].parent.and_then(|p| links.get(p)).is_some_and(|p| p.protected);
        links[i].protected = is_pq(links[i].group.as_deref()) || parent_ok;
    }
    let resumed: Vec<&Link> = links.iter().filter(|l| l.resumed).collect();
    if links.len() < 2 || resumed.is_empty() {
        return String::new();
    }
    let mut parts = Vec::new();
    let classical: Vec<&&Link> = resumed.iter().filter(|l| !is_pq(l.group.as_deref())).collect();
    if classical.is_empty() {
        parts.push(format!("all {} resumed connections negotiated post-quantum key exchange", resumed.len()));
    } else {
        let saved: Vec<String> = classical.iter().filter(|l| l.protected).map(|l| l.n.to_string()).collect();
        let lost: Vec<String> = classical.iter().filter(|l| !l.protected).map(|l| l.n.to_string()).collect();
        if !saved.is_empty() {
            parts.push(format!("connection(s) {} resumed on a classical group but descend from a post-quantum handshake through their tickets: protected as long as the server's ticket keys don't leak", saved.join(", ")));
        }
        if !lost.is_empty() {
            parts.push(format!("connection(s) {} resumed on a classical group with no post-quantum handshake in their lineage: not protected", lost.join(", ")));
        }
    }
    // Does the server re-issue tickets on resumed connections (so the chain can go on)?
    let reissues = resumed.iter().filter(|l| !l.issued.is_empty()).count();
    let deepest = depth(links);
    if reissues == resumed.len() {
        parts.push(format!("the server sends new tickets on every resumed connection, so one full handshake can seed a chain of resumptions with no end of its own (this one reached {deepest} deep); each ticket's lifetime is at most 7 days (RFC 8446), the chain's isn't"));
    } else if reissues == 0 {
        parts.push(format!("the server sends no new ticket on a resumed connection, so every resumption here used a ticket from the full handshake (chain depth {deepest})"));
    } else {
        parts.push(format!("the server sent new tickets on {reissues} of {} resumed connections (chain depth {deepest})", resumed.len()));
    }
    if links.iter().any(|l| l.early_data) {
        parts.push("its tickets allow 0-RTT early data: that data is encrypted from the ticket's secret alone, with no new key exchange, so its protection is the lineage's and nothing more".into());
    }
    parts.join("; ")
}

/// How many resumptions deep the longest chain goes (0: none resumed).
fn depth(links: &[Link]) -> usize {
    let mut d = vec![0usize; links.len()];
    for i in 0..links.len() {
        if links[i].resumed {
            d[i] = links[i].parent.filter(|&p| p < i).map(|p| d[p] + 1).unwrap_or(1);
        }
    }
    d.into_iter().max().unwrap_or(0)
}

#[cfg(feature = "handshake")]
pub use imp::check;

#[cfg(feature = "handshake")]
mod imp {
    use super::{read, read_lineage, Link, ResumeOutcome, Resumption};
    use crate::confirm::{Observe, STACK};
    use crate::{connect_to, group_name, no_http_alpn, Endpoint, Starttls, READ_TIMEOUT};
    use rustls::client::{ClientSessionMemoryCache, ClientSessionStore, Resumption as Res, Tls12ClientSessionValue, Tls13ClientSessionValue};
    use rustls::crypto::{aws_lc_rs, CryptoProvider};
    use rustls::pki_types::ServerName;
    use rustls::{HandshakeKind, NamedGroup};
    use std::collections::VecDeque;
    use std::io::Write;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    /// A ticket store that remembers where each ticket came from: like rustls's in-memory cache
    /// (newest first), with every ticket numbered and tagged with the connection that received it.
    #[derive(Debug)]
    struct Lineage {
        rest: ClientSessionMemoryCache,
        held: Mutex<VecDeque<(usize, usize, Tls13ClientSessionValue)>>,
        /// (ticket, connection, allows early data), in arrival order.
        issued: Mutex<Vec<(usize, usize, bool)>>,
        /// (connection, ticket offered).
        taken: Mutex<Vec<(usize, usize)>>,
        link: AtomicUsize,
    }

    impl ClientSessionStore for Lineage {
        fn set_kx_hint(&self, n: ServerName<'static>, g: NamedGroup) {
            self.rest.set_kx_hint(n, g)
        }
        fn kx_hint(&self, n: &ServerName<'_>) -> Option<NamedGroup> {
            self.rest.kx_hint(n)
        }
        fn set_tls12_session(&self, n: ServerName<'static>, v: Tls12ClientSessionValue) {
            self.rest.set_tls12_session(n, v)
        }
        fn tls12_session(&self, n: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
            self.rest.tls12_session(n)
        }
        fn remove_tls12_session(&self, n: &ServerName<'static>) {
            self.rest.remove_tls12_session(n)
        }
        fn insert_tls13_ticket(&self, _: ServerName<'static>, v: Tls13ClientSessionValue) {
            let mut issued = self.issued.lock().unwrap();
            let id = issued.len();
            let link = self.link.load(Ordering::Relaxed);
            issued.push((id, link, v.max_early_data_size() > 0));
            self.held.lock().unwrap().push_back((id, link, v));
        }
        fn take_tls13_ticket(&self, _: &ServerName<'static>) -> Option<Tls13ClientSessionValue> {
            let (id, _, v) = self.held.lock().unwrap().pop_back()?;
            self.taken.lock().unwrap().push((self.link.load(Ordering::Relaxed), id));
            Some(v)
        }
    }

    impl Lineage {
        fn tickets_on(&self, link: usize) -> usize {
            self.issued.lock().unwrap().iter().filter(|t| t.1 == link).count()
        }
    }

    struct Done {
        group: Option<String>,
        kind: Option<HandshakeKind>,
    }

    /// One complete handshake (connection number `link`), then a read for tickets: until one
    /// arrives or 2 s pass, and 300 ms more after the first (servers send two or more together).
    fn handshake(ep: &Endpoint, starttls: Option<Starttls>, config: &Arc<rustls::ClientConfig>, name: &ServerName<'static>, store: &Lineage, link: usize) -> Result<Done, String> {
        store.link.store(link, Ordering::Relaxed);
        let mut conn = rustls::ClientConnection::new(config.clone(), name.clone()).map_err(|e| e.to_string())?;
        let (mut sock, _) = connect_to(ep, starttls)?;
        let _ = sock.set_read_timeout(Some(READ_TIMEOUT));
        let _ = sock.set_write_timeout(Some(READ_TIMEOUT));
        let deadline = Instant::now() + READ_TIMEOUT * 2;
        while conn.is_handshaking() {
            if Instant::now() > deadline {
                return Err("the handshake didn't finish in time".into());
            }
            match conn.complete_io(&mut sock) {
                Ok((0, 0)) if conn.is_handshaking() => return Err("the server closed the connection during the handshake".into()),
                Ok(_) => {}
                Err(e) => return Err(e.to_string()),
            }
        }
        // The client's Finished may still be queued.
        while conn.wants_write() {
            if conn.write_tls(&mut sock).is_err() {
                break;
            }
        }
        let done = Done { group: conn.negotiated_key_exchange_group().map(|g| group_name(u16::from(g.name()))), kind: conn.handshake_kind() };
        let _ = sock.set_read_timeout(Some(Duration::from_millis(100)));
        let mut until = Instant::now() + Duration::from_secs(2);
        let mut extended = false;
        while Instant::now() < until {
            if !extended && store.tickets_on(link) > 0 {
                extended = true;
                until = until.min(Instant::now() + Duration::from_millis(300));
            }
            match conn.read_tls(&mut sock) {
                Ok(0) => break,
                Ok(_) => {
                    if conn.process_new_packets().is_err() {
                        break;
                    }
                    // Application data (HTTP/2 settings) isn't wanted: drain it.
                    let mut sink = [0u8; 4096];
                    while matches!(std::io::Read::read(&mut conn.reader(), &mut sink), Ok(n) if n > 0) {}
                }
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
                Err(_) => break,
            }
        }
        conn.send_close_notify();
        let _ = conn.complete_io(&mut sock);
        let _ = sock.flush();
        Ok(done)
    }

    /// The full handshake, then `resumptions` resumed connections (1 for `--resumption`).
    pub fn check(ep: &Endpoint, starttls: Option<Starttls>, sni: &Option<String>, resumptions: usize) -> Resumption {
        let t = Instant::now();
        let fail = |e: String| Resumption { outcome: ResumeOutcome::Failed, first_group: None, tickets: 0, resumed: false, resumed_group: None, stack: STACK.into(), note: format!("the resumption check didn't complete ({e})"), ms: t.elapsed().as_millis() as u64, error: Some(e), links: vec![], lineage_note: String::new() };
        let groups = vec![aws_lc_rs::kx_group::X25519MLKEM768, aws_lc_rs::kx_group::X25519, aws_lc_rs::kx_group::SECP256R1];
        let provider = Arc::new(CryptoProvider { kx_groups: groups, ..aws_lc_rs::default_provider() });
        let store = Arc::new(Lineage { rest: ClientSessionMemoryCache::new(16), held: Mutex::default(), issued: Mutex::default(), taken: Mutex::default(), link: AtomicUsize::new(0) });
        let config = match rustls::ClientConfig::builder_with_provider(provider.clone()).with_protocol_versions(&[&rustls::version::TLS13]) {
            Ok(b) => b.dangerous().with_custom_certificate_verifier(Arc::new(Observe::new(provider.clone()))).with_no_client_auth(),
            Err(e) => return fail(e.to_string()),
        };
        let mut config = config;
        config.resumption = Res::store(store.clone());
        if !no_http_alpn(ep, starttls) {
            config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        }
        let config = Arc::new(config);
        let name: ServerName<'static> = match sni {
            Some(h) => match ServerName::try_from(h.clone()) {
                Ok(n) => n,
                Err(e) => return fail(e.to_string()),
            },
            None => ServerName::IpAddress(ep.addr.ip().into()),
        };
        let first = match handshake(ep, starttls, &config, &name, &store, 0) {
            Ok(d) => d,
            Err(e) => return fail(e),
        };
        let tickets = store.tickets_on(0);
        let mut done = vec![first];
        let mut error = None;
        for n in 1..=resumptions.max(1) {
            if store.held.lock().unwrap().is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(150));
            match handshake(ep, starttls, &config, &name, &store, n) {
                Ok(d) => done.push(d),
                Err(e) => {
                    error = Some(format!("resumed connection {n}: {e}"));
                    break;
                }
            }
        }
        let issued = store.issued.lock().unwrap().clone();
        let taken = store.taken.lock().unwrap().clone();
        let mut links: Vec<Link> = done
            .iter()
            .enumerate()
            .map(|(n, d)| {
                let ticket = taken.iter().find(|t| t.0 == n).map(|t| t.1);
                Link {
                    n,
                    resumed: d.kind == Some(HandshakeKind::Resumed),
                    group: d.group.clone(),
                    ticket,
                    parent: ticket.and_then(|id| issued.iter().find(|t| t.0 == id)).map(|t| t.1),
                    issued: issued.iter().filter(|t| t.1 == n).map(|t| t.0).collect(),
                    early_data: issued.iter().any(|t| t.1 == n && t.2),
                    protected: false,
                }
            })
            .collect();
        let lineage_note = read_lineage(&mut links);
        if error.is_some() && links.len() < 2 {
            return Resumption { first_group: links[0].group.clone(), tickets, links, ..fail(error.unwrap_or_default()) };
        }
        let second = links.get(1);
        let resumed = second.is_some_and(|l| l.resumed);
        let resumed_group = second.and_then(|l| l.group.clone());
        let (outcome, note) = read(links[0].group.as_deref(), tickets, resumed, resumed_group.as_deref());
        // `--resumption` alone keeps its two-connection report; the chain is for --ticket-lineage.
        let (links, lineage_note) = if resumptions > 1 { (links, lineage_note) } else { (vec![], String::new()) };
        Resumption { outcome, first_group: done[0].group.clone(), tickets, resumed, resumed_group, stack: STACK.into(), note, ms: t.elapsed().as_millis() as u64, error, links, lineage_note }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_the_two_handshakes_say() {
        assert_eq!(read(Some("X25519MLKEM768"), 0, false, None).0, ResumeOutcome::NoTicket);
        assert_eq!(read(Some("X25519MLKEM768"), 2, false, Some("X25519MLKEM768")).0, ResumeOutcome::NotResumed);
        assert_eq!(read(Some("X25519MLKEM768"), 2, true, Some("X25519MLKEM768")).0, ResumeOutcome::ResumedPq);
        let (o, n) = read(Some("X25519MLKEM768"), 1, true, Some("X25519"));
        assert_eq!(o, ResumeOutcome::ResumedClassical);
        assert!(n.contains("returning visitor") && n.contains("ticket keys"), "{n}");
        assert_eq!(read(Some("X25519"), 1, true, Some("X25519")).0, ResumeOutcome::ResumedBothClassical);
    }

    fn link(n: usize, resumed: bool, group: &str, parent: Option<usize>, issued: &[usize]) -> Link {
        Link { n, resumed, group: Some(group.into()), ticket: parent.map(|p| p * 10), parent, issued: issued.to_vec(), early_data: false, protected: false }
    }

    #[test]
    fn a_classical_resumption_is_protected_by_a_post_quantum_ancestor() {
        // PQ full handshake; resumed on X25519 from it; then from that one; all re-issuing.
        let mut v = vec![link(0, false, "X25519MLKEM768", None, &[0, 1]), link(1, true, "X25519", Some(0), &[2]), link(2, true, "X25519", Some(1), &[3])];
        let n = read_lineage(&mut v);
        assert!(v.iter().all(|l| l.protected), "{v:?}");
        assert!(n.contains("descend from a post-quantum handshake") && n.contains("no end of its own") && n.contains("2 deep"), "{n}");
        // A classical full handshake: classical resumptions have nothing to inherit.
        let mut v = vec![link(0, false, "X25519", None, &[0]), link(1, true, "X25519", Some(0), &[]), link(2, true, "X25519MLKEM768", Some(0), &[])];
        let n = read_lineage(&mut v);
        assert_eq!(v.iter().map(|l| l.protected).collect::<Vec<_>>(), [false, false, true]);
        assert!(n.contains("connection(s) 1 resumed on a classical group with no post-quantum") && n.contains("no new ticket"), "{n}");
        // A ticket from a protected connection protects the child even when its parent resumed
        // classically: protection runs down the chain.
        let mut v = vec![link(0, false, "X25519", None, &[0]), link(1, true, "X25519MLKEM768", Some(0), &[1]), link(2, true, "X25519", Some(1), &[])];
        read_lineage(&mut v);
        assert_eq!(v.iter().map(|l| l.protected).collect::<Vec<_>>(), [false, true, true]);
        // Not resumed: a full handshake stands on its own group.
        let mut v = vec![link(0, false, "X25519MLKEM768", None, &[0]), link(1, false, "X25519", None, &[])];
        assert_eq!(read_lineage(&mut v), "");
        assert!(!v[1].protected);
        // 0-RTT is said.
        let mut v = vec![link(0, false, "X25519MLKEM768", None, &[0]), link(1, true, "X25519MLKEM768", Some(0), &[1])];
        v[0].early_data = true;
        assert!(read_lineage(&mut v).contains("0-RTT"));
    }
}
