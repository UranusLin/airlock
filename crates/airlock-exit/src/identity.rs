//! Circuit isolation: an identity is a short label a box connection names
//! (SOCKS5 username, or the user of an HTTP CONNECT `Proxy-Authorization:
//! Basic` header), and each identity's connections use a tunnel of its own.
//!
//! - A label is `[a-z0-9_-]{1,32}`. No label, an empty one, or `default`
//!   means the default tunnel (the exit's own, as without identities). Any
//!   other text is refused `bad_identity` (the label itself is not logged).
//! - Each identity owns one [`Exit`]: its own tunnel, built lazily on first
//!   use, its own watchdog, its own lease and cut, its own resolver for the
//!   names its connections ask for. A flow of an identity is only ever
//!   carried by that identity's tunnel: while it is not ready the flow is
//!   refused (`tunnel_not_ready` / `tunnel_failed` / `tunnel_stopped`), never
//!   carried by the default tunnel or another identity's.
//! - At most [`MAX_IDENTITIES`] identity tunnels besides the default, for
//!   the exit's lifetime; a further label is refused `identity_cap`.
//! - The first flow of a new identity starts its build and is refused
//!   `tunnel_not_ready` (a build takes tens of seconds, longer than client
//!   connect timeouts); a caller polls `/state` `identities.<label>`.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use crate::resolver::Resolver;
use crate::state::{Exit, IdentityTunnels, IdentityView};

/// Identity tunnels allowed besides the default.
pub const MAX_IDENTITIES: usize = 4;
/// A label that is not `[a-z0-9_-]{1,32}`.
pub const BAD_IDENTITY: &str = "bad_identity";
/// A new label while [`MAX_IDENTITIES`] identity tunnels exist.
pub const IDENTITY_CAP: &str = "identity_cap";

/// Reads a requested label: `Ok(None)` is the default tunnel (no label, an
/// empty one, or `default`), `Ok(Some)` an identity.
pub fn parse_label(raw: &[u8]) -> Result<Option<String>, &'static str> {
    if raw.is_empty() || raw == b"default" {
        return Ok(None);
    }
    let ok = raw.len() <= 32
        && raw
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_');
    if !ok {
        return Err(BAD_IDENTITY);
    }
    Ok(Some(String::from_utf8_lossy(raw).into_owned()))
}

/// One identity's tunnel and the resolver for names its connections ask for
/// (DNS over HTTPS through that same tunnel).
#[derive(Clone)]
pub struct IdentityTunnel {
    pub exit: Arc<Exit>,
    pub resolver: Arc<dyn Resolver>,
}

/// Makes the (not yet started) tunnel of a new identity.
pub type MakeTunnel = Box<dyn Fn(&str) -> IdentityTunnel + Send + Sync>;

/// The identity tunnels of one exit.
pub struct Identities {
    cap: usize,
    make: MakeTunnel,
    map: Mutex<BTreeMap<String, IdentityTunnel>>,
}

impl Identities {
    pub fn new(cap: usize, make: MakeTunnel) -> Arc<Self> {
        Arc::new(Identities {
            cap,
            make,
            map: Mutex::new(BTreeMap::new()),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, IdentityTunnel>> {
        self.map.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The tunnel of `label`; a new label gets one (its build starts now)
    /// while fewer than the cap exist, else `identity_cap`.
    pub fn get(&self, label: &str) -> Result<IdentityTunnel, &'static str> {
        let mut map = self.lock();
        if let Some(t) = map.get(label) {
            return Ok(t.clone());
        }
        if map.len() >= self.cap {
            return Err(IDENTITY_CAP);
        }
        let t = (self.make)(label);
        tracing::info!(identity = label, "new identity: building its own tunnel");
        t.exit.start();
        map.insert(label.to_owned(), t.clone());
        Ok(t)
    }

    /// The labels that have a tunnel.
    pub fn labels(&self) -> Vec<String> {
        self.lock().keys().cloned().collect()
    }
}

impl IdentityTunnels for Identities {
    fn views(&self) -> BTreeMap<String, IdentityView> {
        let tunnels: Vec<(String, Arc<Exit>)> = self
            .lock()
            .iter()
            .map(|(k, v)| (k.clone(), v.exit.clone()))
            .collect();
        tunnels.into_iter().map(|(k, e)| (k, e.view())).collect()
    }

    fn exits(&self) -> Vec<Arc<Exit>> {
        self.lock().values().map(|t| t.exit.clone()).collect()
    }

    fn tunnel(&self, label: &str) -> Result<(Arc<Exit>, Arc<dyn Resolver>), &'static str> {
        self.get(label).map(|t| (t.exit, t.resolver))
    }
}

/// Attaches `ids` to the default exit (for the listeners, `/state`, stop and
/// start). The caller keeps `ids` alive (the exit holds it weakly).
pub fn attach(default: &Exit, ids: &Arc<Identities>) {
    let dynamic: Arc<dyn IdentityTunnels> = ids.clone();
    default.attach_identities(Arc::downgrade(&dynamic));
}

/// The gateway part (after `@`) of a Nym address (`client.key@gateway`).
pub fn gateway_of(address: &str) -> Option<&str> {
    address
        .rsplit_once('@')
        .map(|(_, g)| g)
        .filter(|g| !g.is_empty())
}

/// An exit the directory offers: its address, its gateway, its weight.
#[derive(Clone, Debug, PartialEq)]
pub struct Candidate {
    pub address: String,
    pub performance: u8,
}

/// Picks an exit the way the Nym SDK's automatic choice does (at random,
/// weighted by the directory's performance figure), among the candidates
/// whose gateway is not in `taken`. `roll` is uniform in `[0, 1)`. `None`
/// when no candidate is left (or every one left has weight 0).
pub fn choose_exit<'a>(
    cands: &'a [Candidate],
    taken: &std::collections::BTreeSet<String>,
    roll: f64,
) -> Option<&'a Candidate> {
    let free: Vec<&Candidate> = cands
        .iter()
        .filter(|c| gateway_of(&c.address).is_some_and(|g| !taken.contains(g)))
        .collect();
    let total: f64 = free.iter().map(|c| c.performance as f64).sum();
    if total <= 0.0 {
        return None;
    }
    let mut at = roll.clamp(0.0, 1.0 - f64::EPSILON) * total;
    for c in &free {
        let w = c.performance as f64;
        if at < w {
            return Some(c);
        }
        at -= w;
    }
    free.iter().rev().find(|c| c.performance > 0).copied()
}

/// Which gateway each tunnel holds, so identity tunnels are built to exits
/// no other tunnel uses. `owner` is a label, or `default`.
#[derive(Default)]
pub struct ExitBook {
    held: Mutex<BTreeMap<String, String>>,
}

impl ExitBook {
    pub fn new() -> Arc<Self> {
        Arc::new(ExitBook::default())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, String>> {
        self.held.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Records that `owner`'s tunnel uses `gateway` (replacing its earlier
    /// one); `None` forgets it.
    pub fn hold(&self, owner: &str, gateway: Option<&str>) {
        let mut h = self.lock();
        match gateway {
            Some(g) => {
                h.insert(owner.to_owned(), g.to_owned());
            }
            None => {
                h.remove(owner);
            }
        }
    }

    /// Gateways held by owners other than `owner`.
    pub fn taken_by_others(&self, owner: &str) -> std::collections::BTreeSet<String> {
        self.lock()
            .iter()
            .filter(|(o, _)| o.as_str() != owner)
            .map(|(_, g)| g.clone())
            .collect()
    }

    /// Picks an exit for `owner` among `cands` that no other owner holds and
    /// records it, in one step (two builds never pick the same one).
    pub fn pick(&self, owner: &str, cands: &[Candidate], roll: f64) -> Option<Candidate> {
        let mut h = self.lock();
        let taken = h
            .iter()
            .filter(|(o, _)| o.as_str() != owner)
            .map(|(_, g)| g.clone())
            .collect();
        let c = choose_exit(cands, &taken, roll)?.clone();
        if let Some(g) = gateway_of(&c.address) {
            h.insert(owner.to_owned(), g.to_owned());
        }
        Some(c)
    }
}

/// A number in `[0, 1)` that differs between calls (std's per-process
/// random hash keys and the clock); for picking an exit, not for secrets.
pub fn roll() -> f64 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0),
    );
    (h.finish() >> 11) as f64 / (1u64 << 53) as f64
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn labels() {
        assert_eq!(parse_label(b""), Ok(None));
        assert_eq!(parse_label(b"default"), Ok(None));
        assert_eq!(parse_label(b"alice"), Ok(Some("alice".into())));
        assert_eq!(parse_label(b"a-1_b"), Ok(Some("a-1_b".into())));
        assert_eq!(parse_label(&[b'a'; 32]), Ok(Some("a".repeat(32))));
        for bad in [
            &[b'a'; 33][..],
            b"Alice",
            b"a b",
            b"a.b",
            b"a:b",
            b"\xff",
            b"a\n",
            b"DEFAULT",
        ] {
            assert_eq!(parse_label(bad), Err(BAD_IDENTITY), "{bad:?}");
        }
    }

    fn cand(addr: &str, p: u8) -> Candidate {
        Candidate {
            address: addr.into(),
            performance: p,
        }
    }

    #[test]
    fn an_exit_held_by_another_tunnel_is_never_chosen() {
        let cands = [cand("a.k@G1", 90), cand("b.k@G2", 90), cand("c.k@G3", 0)];
        let taken: BTreeSet<String> = ["G1".to_string()].into();
        for i in 0..100 {
            let c = choose_exit(&cands, &taken, i as f64 / 100.0).unwrap();
            assert_eq!(c.address, "b.k@G2");
        }
        let all: BTreeSet<String> = ["G1".to_string(), "G2".to_string()].into();
        // Only a weight-0 exit is left: none.
        assert_eq!(choose_exit(&cands, &all, 0.5), None);
        assert_eq!(choose_exit(&[], &BTreeSet::new(), 0.5), None);
    }

    #[test]
    fn choice_is_weighted_by_performance() {
        let cands = [cand("a.k@G1", 10), cand("b.k@G2", 30)];
        let none = BTreeSet::new();
        assert_eq!(choose_exit(&cands, &none, 0.0).unwrap().address, "a.k@G1");
        assert_eq!(choose_exit(&cands, &none, 0.24).unwrap().address, "a.k@G1");
        assert_eq!(choose_exit(&cands, &none, 0.26).unwrap().address, "b.k@G2");
        assert_eq!(choose_exit(&cands, &none, 0.999).unwrap().address, "b.k@G2");
    }

    #[test]
    fn the_book_gives_two_owners_different_gateways() {
        let book = ExitBook::new();
        let cands = [cand("a.k@G1", 50), cand("b.k@G2", 50), cand("c.k@G3", 50)];
        book.hold("default", Some("G1"));
        let x = book.pick("x", &cands, 0.0).unwrap();
        let y = book.pick("y", &cands, 0.0).unwrap();
        assert_ne!(gateway_of(&x.address), Some("G1"));
        assert_ne!(gateway_of(&y.address), Some("G1"));
        assert_ne!(x.address, y.address);
        // A rebuild of x may keep its own gateway but not take y's.
        let taken = book.taken_by_others("x");
        assert!(taken.contains("G1") && taken.contains(gateway_of(&y.address).unwrap()));
        assert!(
            book.pick("z", &cands, 0.5).is_none(),
            "three gateways, three owners"
        );
        book.hold("y", None);
        assert!(book.pick("z", &cands, 0.5).is_some());
    }

    #[test]
    fn rolls_are_in_range() {
        for _ in 0..1000 {
            let r = roll();
            assert!((0.0..1.0).contains(&r));
        }
    }
}
