//! Circuit isolation: each identity (SOCKS5 username, CONNECT
//! Proxy-Authorization user) has a tunnel of its own, never shared and never
//! a fallback; at most four besides the default; a failed identity tunnel
//! refuses only its own flows.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const ECHO: [u8; 4] = [93, 184, 216, 34];

async fn echo_once(s: &mut TcpStream) {
    s.write_all(b"ping").await.unwrap();
    let mut b = [0u8; 4];
    s.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"ping");
}

/// Box dials on an identity's tunnels (health probes left out).
fn dials(p: &IdParts) -> Vec<String> {
    p.factory
        .dialed()
        .iter()
        .map(|x| x.to_string())
        .filter(|a| a != PROBE_TARGET)
        .collect()
}

fn lines_for<'a>(lines: &'a [Value], identity: Option<&str>) -> Vec<&'a Value> {
    lines
        .iter()
        .filter(|l| l["identity"].as_str() == identity)
        .collect()
}

#[tokio::test]
async fn the_first_flow_of_an_identity_starts_its_tunnel_and_is_refused() {
    let st = start(Opts::default()).await;
    let (_s, rep) = socks5_connect_as(st.socks, b"alice", SocksTarget::V4(ECHO), 443).await;
    assert_eq!(rep, 0x01, "not ready yet: general failure");
    let lines = wait_lines(&st.log_path, 1, Duration::from_secs(2)).await;
    assert_eq!(lines[0]["reason"], "tunnel_not_ready");
    assert_eq!(lines[0]["identity"], "alice");
    assert_eq!(lines[0]["ip"], "93.184.216.34");
    // The build it started goes ready; the next flow is carried.
    let alice = st.identity("alice").expect("first use made the tunnel");
    assert!(alice.exit.wait_ready(Duration::from_secs(2)).await);
    let (mut s, rep) = socks5_connect_as(st.socks, b"alice", SocksTarget::V4(ECHO), 443).await;
    assert_eq!(rep, 0);
    echo_once(&mut s).await;
}

#[tokio::test]
async fn two_identities_never_share_a_tunnel() {
    let st = start(Opts::default()).await;
    let alice = st.ready_identity("alice").await;
    let bob = st.ready_identity("bob").await;

    let (mut a, rep) =
        socks5_connect_as(st.socks, b"alice", SocksTarget::V4([1, 1, 1, 1]), 443).await;
    assert_eq!(rep, 0);
    echo_once(&mut a).await;
    let (mut b, rep) =
        socks5_connect_as(st.socks, b"bob", SocksTarget::V4([8, 8, 8, 8]), 443).await;
    assert_eq!(rep, 0);
    echo_once(&mut b).await;
    let (mut d, rep) = socks5_connect(st.socks, SocksTarget::V4([9, 9, 9, 10]), 443).await;
    assert_eq!(rep, 0);
    echo_once(&mut d).await;

    // Each dial went through its own identity's tunnel and no other.
    let a_dials = dials(&alice);
    let b_dials = dials(&bob);
    let d_dials: Vec<String> = st.box_dials().iter().map(|x| x.to_string()).collect();
    assert_eq!(a_dials, ["1.1.1.1:443"]);
    assert_eq!(b_dials, ["8.8.8.8:443"]);
    assert_eq!(d_dials, ["9.9.9.10:443"]);

    // Three distinct tunnels.
    let ta = alice.factory.current().unwrap();
    let tb = bob.factory.current().unwrap();
    let td = st.factory.current().unwrap();
    assert!(!Arc::ptr_eq(&ta, &tb));
    assert!(!Arc::ptr_eq(&ta, &td));
    assert!(!Arc::ptr_eq(&tb, &td));

    drop((a, b, d));
    let lines = wait_lines(&st.log_path, 3, Duration::from_secs(3)).await;
    assert_eq!(lines_for(&lines, Some("alice"))[0]["ip"], "1.1.1.1");
    assert_eq!(lines_for(&lines, Some("bob"))[0]["ip"], "8.8.8.8");
    let default = lines_for(&lines, None);
    assert_eq!(default[0]["ip"], "9.9.9.10");
    assert!(
        default[0].get("identity").is_none(),
        "the default tunnel's lines carry no identity field"
    );
}

#[tokio::test]
async fn names_of_an_identity_are_resolved_through_its_own_resolver() {
    let st = start(Opts::default()).await;
    let alice = st.ready_identity("alice").await;
    let (mut s, rep) = socks5_connect_as(st.socks, b"alice", SocksTarget::Name(ID_NAME), 443).await;
    assert_eq!(rep, 0);
    echo_once(&mut s).await;
    assert_eq!(alice.resolver.queries(), [ID_NAME]);
    // The default resolver (NoResolver here) was never asked: had it been,
    // the flow would have been refused no_resolver.
    assert_eq!(dials(&alice), ["93.184.216.34:443"]);
}

#[tokio::test]
async fn at_most_four_identity_tunnels_then_identity_cap() {
    let st = start(Opts::default()).await;
    for l in ["a1", "a2", "a3", "a4"] {
        st.ready_identity(l).await;
    }
    let (_s, rep) = socks5_connect_as(st.socks, b"a5", SocksTarget::V4(ECHO), 443).await;
    assert_eq!(rep, 0x02);
    let (_c, head) = http_connect_with(
        st.connect,
        "1.1.1.1:443",
        "Proxy-Authorization: Basic YTY6eA==\r\n", // a6:x
    )
    .await;
    assert!(head.starts_with("HTTP/1.1 503"), "{head}");
    assert!(head.contains("X-Airlock-Reason: identity_cap"), "{head}");
    assert!(st.identity("a5").is_none() && st.identity("a6").is_none());
    assert_eq!(st.identities.labels(), ["a1", "a2", "a3", "a4"]);

    let lines = wait_lines(&st.log_path, 2, Duration::from_secs(2)).await;
    let a5 = lines_for(&lines, Some("a5"));
    assert_eq!(a5[0]["reason"], "identity_cap");
    assert_eq!(a5[0]["verdict"], "refused");
    assert_eq!(a5[0]["ip"], "93.184.216.34");
    assert_eq!(lines_for(&lines, Some("a6"))[0]["reason"], "identity_cap");

    // The four still carry; the default too.
    let (mut s, rep) = socks5_connect_as(st.socks, b"a4", SocksTarget::V4(ECHO), 443).await;
    assert_eq!(rep, 0);
    echo_once(&mut s).await;
    let (mut s, rep) = socks5_connect(st.socks, SocksTarget::V4(ECHO), 443).await;
    assert_eq!(rep, 0);
    echo_once(&mut s).await;
}

#[tokio::test]
async fn a_failed_identity_tunnel_refuses_only_its_own_flows() {
    let st = start(Opts::default()).await;
    let alice = st.ready_identity("alice").await;
    let bob = st.ready_identity("bob").await;
    st.factory.set_behavior(
        "1.1.1.1:443".parse().unwrap(),
        airlock_exit::testing::Behavior::HoldOpen,
    );
    alice.factory.set_behavior(
        "1.1.1.1:443".parse().unwrap(),
        airlock_exit::testing::Behavior::HoldOpen,
    );
    bob.factory.set_behavior(
        "1.1.1.1:443".parse().unwrap(),
        airlock_exit::testing::Behavior::HoldOpen,
    );

    // One open relay per tunnel.
    let (mut ra, rep) =
        socks5_connect_as(st.socks, b"alice", SocksTarget::V4([1, 1, 1, 1]), 443).await;
    assert_eq!(rep, 0);
    let (mut rb, rep) =
        socks5_connect_as(st.socks, b"bob", SocksTarget::V4([1, 1, 1, 1]), 443).await;
    assert_eq!(rep, 0);
    let (mut rd, rep) = socks5_connect(st.socks, SocksTarget::V4([1, 1, 1, 1]), 443).await;
    assert_eq!(rep, 0);

    alice.factory.current().unwrap().fail("bridge closed");
    assert!(
        closed_within(&mut ra, Duration::from_secs(2)).await,
        "alice's relay is cut"
    );
    assert!(
        !closed_within(&mut rb, Duration::from_millis(300)).await,
        "bob's stays"
    );
    assert!(
        !closed_within(&mut rd, Duration::from_millis(300)).await,
        "the default's stays"
    );

    // New alice flows are refused; bob and the default still carry.
    let (_s, rep) = socks5_connect_as(st.socks, b"alice", SocksTarget::V4(ECHO), 443).await;
    assert_eq!(rep, 0x01);
    let (mut s, rep) = socks5_connect_as(st.socks, b"bob", SocksTarget::V4(ECHO), 443).await;
    assert_eq!(rep, 0);
    echo_once(&mut s).await;
    let (mut s, rep) = socks5_connect(st.socks, SocksTarget::V4(ECHO), 443).await;
    assert_eq!(rep, 0);
    echo_once(&mut s).await;
    assert_eq!(st.exit.snapshot().state, "ready");
    assert_eq!(bob.exit.snapshot().state, "ready");
    assert_eq!(alice.exit.snapshot().state, "failed");
    // Nothing of alice's was dialed anywhere else after the failure.
    assert_eq!(
        dials(&bob)
            .iter()
            .filter(|a| *a == "93.184.216.34:443")
            .count(),
        1,
        "only bob's own flow"
    );
    assert_eq!(
        st.box_dials()
            .iter()
            .filter(|a| a.to_string() == "93.184.216.34:443")
            .count(),
        1,
        "only the default flow's own dial"
    );

    let lines = wait_lines(&st.log_path, 5, Duration::from_secs(3)).await;
    let a = lines_for(&lines, Some("alice"));
    assert!(
        a.iter()
            .any(|l| l["verdict"] == "tunnelled" && l["reason"] == "tunnel_failed")
    );
    assert!(
        a.iter()
            .any(|l| l["verdict"] == "refused" && l["reason"] == "tunnel_failed")
    );
}

#[tokio::test]
async fn a_dead_dial_fails_only_the_tunnel_it_was_made_on() {
    let st = start(Opts::default()).await;
    let alice = st.ready_identity("alice").await;
    let gen_default = st.exit.snapshot().generation;
    alice.factory.current().unwrap().fail_dials("bridge closed");
    let (_s, rep) = socks5_connect_as(st.socks, b"alice", SocksTarget::V4(ECHO), 443).await;
    assert_ne!(rep, 0);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(alice.exit.snapshot().state, "failed");
    let d = st.exit.snapshot();
    assert_eq!(
        (d.state, d.generation),
        ("ready", gen_default),
        "default untouched"
    );

    // And the reverse: a dead dial on the default leaves an identity alone.
    let bob = st.ready_identity("bob").await;
    st.factory.current().unwrap().fail_dials("bridge closed");
    let (_s, rep) = socks5_connect(st.socks, SocksTarget::V4(ECHO), 443).await;
    assert_ne!(rep, 0);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(st.exit.snapshot().state, "failed");
    assert_eq!(bob.exit.snapshot().state, "ready");
    let (mut s, rep) = socks5_connect_as(st.socks, b"bob", SocksTarget::V4(ECHO), 443).await;
    assert_eq!(rep, 0);
    echo_once(&mut s).await;
}

#[tokio::test]
async fn invalid_labels_are_refused_and_make_no_tunnel() {
    let st = start(Opts::default()).await;
    let (_s, rep) = socks5_connect_as(
        st.socks,
        b"Not A Label",
        SocksTarget::Name("example.com"),
        443,
    )
    .await;
    assert_eq!(rep, 0x02);
    let (_s, rep) = socks5_connect_as(st.socks, &[b'x'; 33], SocksTarget::V4(ECHO), 8545).await;
    assert_eq!(rep, 0x02);
    for header in [
        "Proxy-Authorization: Basic QUxJQ0U6eA==\r\n", // ALICE:x
        "Proxy-Authorization: Bearer abc\r\n",
        "Proxy-Authorization: Basic !!!\r\n",
    ] {
        let (_c, head) = http_connect_with(st.connect, "1.1.1.1:443", header).await;
        assert!(head.starts_with("HTTP/1.1 403"), "{header}: {head}");
        assert!(head.contains("X-Airlock-Reason: bad_identity"), "{head}");
    }
    assert!(st.identities.labels().is_empty(), "no tunnel was made");
    assert!(st.box_dials().is_empty(), "nothing dialed");

    let lines = wait_flows(&st.log_path, 5, Duration::from_secs(3)).await;
    assert!(lines.iter().all(|l| l["reason"] == "bad_identity"));
    assert!(
        lines.iter().all(|l| l.get("identity").is_none()),
        "a bad label is not logged"
    );
    let text = std::fs::read_to_string(&st.log_path).unwrap();
    assert!(!text.contains("Not A Label") && !text.contains("secret"));
    // Each refusal carries what was asked for.
    assert!(
        lines
            .iter()
            .any(|l| l["host"] == "example.com" && l["port"] == 443)
    );
    assert!(
        lines
            .iter()
            .any(|l| l["ip"] == "93.184.216.34" && l["port"] == 8545)
    );
}

#[tokio::test]
async fn connect_carries_an_identity_in_proxy_authorization() {
    let st = start(Opts::default()).await;
    let carol = st.ready_identity("carol").await;
    // carol:anything
    let (mut s, head) = http_connect_with(
        st.connect,
        "1.1.1.1:443",
        "Proxy-Authorization: Basic Y2Fyb2w6YW55dGhpbmc=\r\n",
    )
    .await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    echo_once(&mut s).await;
    drop(s);
    assert_eq!(dials(&carol), ["1.1.1.1:443"]);
    assert!(st.box_dials().is_empty());
    let lines = wait_lines(&st.log_path, 1, Duration::from_secs(3)).await;
    assert_eq!(lines[0]["identity"], "carol");
    assert_eq!(lines[0]["via"], "connect");
}

#[tokio::test]
async fn no_identity_and_the_default_label_use_the_default_tunnel_as_before() {
    let st = start(Opts::default()).await;
    let (mut s, rep) = socks5_connect(st.socks, SocksTarget::V4(ECHO), 443).await;
    assert_eq!(rep, 0);
    echo_once(&mut s).await;
    let (mut s2, rep) = socks5_connect_as(st.socks, b"default", SocksTarget::V4(ECHO), 443).await;
    assert_eq!(rep, 0);
    echo_once(&mut s2).await;
    let (mut c, head) = http_connect(st.connect, "1.1.1.1:443").await;
    assert!(head.starts_with("HTTP/1.1 200"));
    echo_once(&mut c).await;
    drop((s, s2, c));
    assert!(st.identities.labels().is_empty());
    assert_eq!(st.box_dials().len(), 3);
    let lines = wait_lines(&st.log_path, 3, Duration::from_secs(3)).await;
    assert!(lines.iter().all(|l| l.get("identity").is_none()));
}

#[tokio::test]
async fn refusals_of_different_identities_are_not_merged() {
    let st = start(Opts::default()).await;
    st.ready_identity("alice").await;
    st.ready_identity("bob").await;
    // The same non-public destination, refused for two identities and the
    // default within one second: three individual lines.
    for user in [&b"alice"[..], b"bob", b""] {
        let (_s, rep) = if user.is_empty() {
            socks5_connect(st.socks, SocksTarget::V4([10, 0, 0, 1]), 80).await
        } else {
            socks5_connect_as(st.socks, user, SocksTarget::V4([10, 0, 0, 1]), 80).await
        };
        assert_eq!(rep, 0x02);
    }
    let lines = wait_lines(&st.log_path, 3, Duration::from_secs(2)).await;
    assert_eq!(lines.len(), 3, "{lines:?}");
    assert_eq!(lines_for(&lines, Some("alice")).len(), 1);
    assert_eq!(lines_for(&lines, Some("bob")).len(), 1);
    assert_eq!(lines_for(&lines, None).len(), 1);
}

#[tokio::test]
async fn state_lists_identity_tunnels_and_stop_reaches_them() {
    let st = start(Opts::default()).await;
    let (_, body) = control(st.control, "GET", "/state").await;
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["identities"], serde_json::json!({}));
    assert_eq!(v["builds"], 1);
    assert_eq!(v["build_failures"], 0);

    let alice = st.ready_identity("alice").await;
    let (_, body) = control(st.control, "GET", "/state").await;
    let v: Value = serde_json::from_str(&body).unwrap();
    let a = &v["identities"]["alice"];
    assert_eq!(a["state"], "ready");
    assert_eq!(a["builds"], 1);
    assert_eq!(a["ipr_connected"], "fake.client@fakegateway");
    for k in [
        "setup_ms",
        "first_probe_ms",
        "generation",
        "ready_at",
        "failed_at",
        "probes_ok",
        "error",
    ] {
        assert!(a.get(k).is_some(), "{k}");
    }

    let (status, _) = control(st.control, "POST", "/tunnel/stop").await;
    assert_eq!(status, 200);
    assert_eq!(alice.exit.snapshot().error.as_deref(), Some("stopped"));
    let (_s, rep) = socks5_connect_as(st.socks, b"alice", SocksTarget::V4(ECHO), 443).await;
    assert_eq!(rep, 0x01);
    let (status, _) = control(st.control, "POST", "/tunnel/start").await;
    assert_eq!(status, 202);
    assert!(alice.exit.wait_ready(Duration::from_secs(2)).await);
    assert!(st.exit.wait_ready(Duration::from_secs(2)).await);
}

#[tokio::test]
async fn the_control_endpoint_makes_an_identity_tunnel() {
    let st = start(Opts::default()).await;
    let (status, body) = control(st.control, "POST", "/identity/alice").await;
    assert_eq!(status, 202, "{body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert!(v["state"].is_string() && v["builds"].is_u64(), "{v}");
    let alice = st.identity("alice").expect("made");
    assert!(alice.exit.wait_ready(Duration::from_secs(2)).await);
    // Asking again keeps the same tunnel.
    let (status, _) = control(st.control, "POST", "/identity/alice").await;
    assert_eq!(status, 202);
    assert_eq!(alice.factory.builds(), 1);
    for bad in [
        "/identity/Alice",
        "/identity/",
        "/identity/default",
        "/identity/a%20b",
    ] {
        let (status, body) = control(st.control, "POST", bad).await;
        assert_eq!(status, 403, "{bad}: {body}");
    }
    for l in ["b", "c", "d"] {
        assert_eq!(
            control(st.control, "POST", &format!("/identity/{l}"))
                .await
                .0,
            202
        );
    }
    let (status, body) = control(st.control, "POST", "/identity/e").await;
    assert_eq!(status, 503);
    assert!(body.contains("identity_cap"));
}

// ------------------------------------------------- stop means stop (review I1)

#[tokio::test]
async fn after_stop_no_label_is_served_and_nothing_is_built() {
    let st = start(Opts::default()).await;
    let alice = st.ready_identity("alice").await;
    let (status, _) = control(st.control, "POST", "/tunnel/stop").await;
    assert_eq!(status, 200);

    // A label that arrives after the stop: refused, no tunnel made.
    let (_s, rep) = socks5_connect_as(st.socks, b"newbie", SocksTarget::V4(ECHO), 443).await;
    assert_eq!(rep, 0x01);
    let (_c, head) = http_connect_with(
        st.connect,
        "1.1.1.1:443",
        "Proxy-Authorization: Basic bmV3Ong=\r\n", // new:x
    )
    .await;
    assert!(head.starts_with("HTTP/1.1 503"), "{head}");
    assert!(head.contains("X-Airlock-Reason: tunnel_stopped"), "{head}");
    // The control endpoint builds nothing either, for a new or a known label.
    for path in ["/identity/newbie", "/identity/alice"] {
        let (status, body) = control(st.control, "POST", path).await;
        assert_eq!(status, 409, "{path}: {body}");
        assert!(body.contains("tunnel_stopped"), "{body}");
    }
    // A known label is refused too.
    let (_s, rep) = socks5_connect_as(st.socks, b"alice", SocksTarget::V4(ECHO), 443).await;
    assert_eq!(rep, 0x01);
    assert_eq!(st.identities.labels(), ["alice"], "no new slot");
    assert!(st.identity("newbie").is_none() && st.identity("new").is_none());
    assert_eq!(alice.factory.builds(), 1, "alice not rebuilt");
    assert!(st.box_dials().is_empty() && dials(&alice).is_empty());

    let lines = wait_lines(&st.log_path, 4, Duration::from_secs(2)).await;
    assert!(
        lines
            .iter()
            .all(|l| l["verdict"] == "refused" && l["reason"] == "tunnel_stopped"),
        "{lines:?}"
    );
    assert_eq!(lines_for(&lines, Some("newbie")).len(), 1);
    assert_eq!(lines_for(&lines, Some("new")).len(), 1);

    // After start, labels are served again (a new one included).
    let (status, _) = control(st.control, "POST", "/tunnel/start").await;
    assert_eq!(status, 202);
    assert!(alice.exit.wait_ready(Duration::from_secs(2)).await);
    let newbie = st.ready_identity("newbie").await;
    let (mut s, rep) = socks5_connect_as(st.socks, b"newbie", SocksTarget::V4(ECHO), 443).await;
    assert_eq!(rep, 0);
    echo_once(&mut s).await;
    assert_eq!(dials(&newbie), ["93.184.216.34:443"]);
}

#[tokio::test]
async fn a_build_in_flight_when_stop_arrives_never_becomes_usable() {
    let st = start(Opts {
        identity_gate_open: false,
        ..Opts::default()
    })
    .await;
    let (status, _) = control(st.control, "POST", "/identity/alice").await;
    assert_eq!(status, 202);
    let alice = st.identity("alice").unwrap();
    // The build is waiting at the gate when the stop comes.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(alice.factory.attempts(), 1);
    let (status, _) = control(st.control, "POST", "/tunnel/stop").await;
    assert_eq!(status, 200);
    alice.factory.open_gate();
    assert!(
        !alice.exit.wait_ready(Duration::from_millis(500)).await,
        "the build that finished after the stop must not go ready"
    );
    assert_eq!(alice.exit.snapshot().error.as_deref(), Some("stopped"));
    // Whatever that build made was shut down.
    for t in alice.factory.all() {
        assert!(t.is_shut_down(), "an orphaned build must be shut down");
    }
    let (_s, rep) = socks5_connect_as(st.socks, b"alice", SocksTarget::V4(ECHO), 443).await;
    assert_eq!(rep, 0x01);
    assert!(dials(&alice).is_empty(), "nothing carried");
    let lines = wait_lines(&st.log_path, 1, Duration::from_secs(2)).await;
    assert_eq!(lines[0]["reason"], "tunnel_stopped");
    // Start brings it back.
    control(st.control, "POST", "/tunnel/start").await;
    assert!(alice.exit.wait_ready(Duration::from_secs(2)).await);
}

// ------------------------------------------------------ slots (review M2, M9)

#[tokio::test]
async fn concurrent_first_uses_never_exceed_the_cap() {
    let st = start(Opts::default()).await;
    let socks = st.socks;
    let mut tasks = Vec::new();
    for i in 0..16 {
        tasks.push(tokio::spawn(async move {
            let label = format!("c{i}");
            socks5_connect_as(socks, label.as_bytes(), SocksTarget::V4(ECHO), 443)
                .await
                .1
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    assert_eq!(
        st.identities.labels().len(),
        4,
        "{:?}",
        st.identities.labels()
    );
    assert_eq!(
        st.id_parts.lock().unwrap().len(),
        4,
        "only four tunnels made"
    );
    let lines = wait_lines(&st.log_path, 16, Duration::from_secs(3)).await;
    let capped = lines
        .iter()
        .filter(|l| l["reason"] == "identity_cap")
        .count();
    assert_eq!(capped, 12, "{lines:?}");
}

#[tokio::test]
async fn a_slot_whose_tunnel_never_became_ready_is_released_on_build_failure() {
    let st = start(Opts {
        identity_gate_open: false,
        ..Opts::default()
    })
    .await;
    // Four junk labels whose builds fail take the four slots only for as
    // long as their builds last.
    for l in ["j1", "j2", "j3", "j4"] {
        assert_eq!(
            control(st.control, "POST", &format!("/identity/{l}"))
                .await
                .0,
            202
        );
    }
    let (status, _) = control(st.control, "POST", "/identity/alice").await;
    assert_eq!(status, 503, "cap reached while the four are building");
    let junk: Vec<IdParts> = ["j1", "j2", "j3", "j4"]
        .iter()
        .map(|l| st.identity(l).unwrap())
        .collect();
    for p in &junk {
        p.factory.fail_builds(Some("no exit left"));
        p.factory.open_gate();
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while !st.identities.labels().is_empty() && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(st.identities.labels().is_empty(), "released");
    let mut released = st.released.lock().unwrap().clone();
    released.sort();
    assert_eq!(released, ["j1", "j2", "j3", "j4"]);
    for p in &junk {
        assert_eq!(
            p.exit.snapshot().error.as_deref(),
            Some("stopped"),
            "no rebuild keeps running"
        );
    }
    // A slot is free again.
    let (status, _) = control(st.control, "POST", "/identity/alice").await;
    assert_eq!(status, 202);
    st.identity("alice").unwrap().factory.open_gate();
    assert!(
        st.identity("alice")
            .unwrap()
            .exit
            .wait_ready(Duration::from_secs(2))
            .await
    );
    // Asked again, a released label counts its earlier attempts in /state.
    assert_eq!(control(st.control, "POST", "/identity/j1").await.0, 202);
    let (_, body) = control(st.control, "GET", "/state").await;
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        v["identities"]["j1"]["builds"], 2,
        "{}",
        v["identities"]["j1"]
    );
    assert!(v["identities"]["j1"]["build_failures"].as_u64().unwrap() >= 1);
}

#[tokio::test]
async fn a_slot_that_was_ready_once_is_kept_after_its_tunnel_fails() {
    let st = start(Opts::default()).await;
    let alice = st.ready_identity("alice").await;
    alice.factory.current().unwrap().fail("bridge closed");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(alice.exit.snapshot().state, "failed");
    assert_eq!(
        st.identities.labels(),
        ["alice"],
        "kept until the exit stops"
    );
    assert!(st.released.lock().unwrap().is_empty());
}

// ---------------------------------------- identity-required mode (review I2)

#[tokio::test]
async fn identity_required_mode_refuses_unlabelled_and_transparent_flows() {
    let st = start(Opts::default()).await;
    let alice = st.ready_identity("alice").await;
    let (status, body) = control(st.control, "POST", "/identity-required/127.0.0.1").await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("\"count\":1"), "{body}");
    let (_, body) = control(st.control, "GET", "/state").await;
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["identity_required"]["127.0.0.1"], 1);

    // SOCKS5 without a username, and with the `default` label.
    let (_s, rep) = socks5_connect(st.socks, SocksTarget::V4(ECHO), 443).await;
    assert_eq!(rep, 0x02);
    let (_s, rep) =
        socks5_connect_as(st.socks, b"default", SocksTarget::Name("example.com"), 443).await;
    assert_eq!(rep, 0x02);
    // CONNECT without Proxy-Authorization: a 407 challenge.
    let (_c, head) = http_connect(st.connect, "1.1.1.1:443").await;
    assert!(head.starts_with("HTTP/1.1 407"), "{head}");
    assert!(head.contains("Proxy-Authenticate: Basic"), "{head}");
    assert!(
        head.contains("X-Airlock-Reason: identity_required"),
        "{head}"
    );
    // A redirected connection (a program that ignores the proxy settings).
    let mut t = TcpStream::connect(st.transparent).await.unwrap();
    assert!(closed_within(&mut t, Duration::from_secs(2)).await);
    // The default tunnel carried none of it.
    assert!(st.box_dials().is_empty());

    // A valid label is carried, on its own tunnel.
    let (mut s, rep) = socks5_connect_as(st.socks, b"alice", SocksTarget::V4(ECHO), 443).await;
    assert_eq!(rep, 0);
    echo_once(&mut s).await;
    drop(s);
    assert_eq!(dials(&alice), ["93.184.216.34:443"]);

    let lines = wait_lines(&st.log_path, 5, Duration::from_secs(3)).await;
    let req: Vec<&Value> = lines
        .iter()
        .filter(|l| l["reason"] == "identity_required")
        .collect();
    assert_eq!(req.len(), 4, "{lines:?}");
    assert!(
        req.iter()
            .all(|l| l["verdict"] == "refused" && l.get("identity").is_none())
    );
    let vias: std::collections::BTreeSet<&str> =
        req.iter().map(|l| l["via"].as_str().unwrap()).collect();
    assert_eq!(
        vias,
        ["connect", "socks5", "transparent"].into_iter().collect()
    );
    // Each refusal carries what was asked for.
    assert!(req.iter().any(|l| l["host"] == "example.com"));
    assert!(
        req.iter()
            .any(|l| l["ip"] == "1.1.1.1" && l["via"] == "connect")
    );
    assert!(
        req.iter()
            .any(|l| l["ip"] == "93.184.216.34" && l["via"] == "transparent")
    );
}

#[tokio::test]
async fn identity_required_mode_is_counted_and_taken_back() {
    let st = start(Opts::default()).await;
    assert_eq!(
        control(st.control, "POST", "/identity-required/127.0.0.1")
            .await
            .0,
        200
    );
    assert_eq!(
        control(st.control, "POST", "/identity-required/127.0.0.1")
            .await
            .0,
        200
    );
    let (status, body) = control(st.control, "DELETE", "/identity-required/127.0.0.1").await;
    assert_eq!(status, 200);
    assert!(body.contains("\"count\":1"), "{body}");
    let (_s, rep) = socks5_connect(st.socks, SocksTarget::V4(ECHO), 443).await;
    assert_eq!(rep, 0x02, "still required: one run still holds it");
    let (_, body) = control(st.control, "DELETE", "/identity-required/127.0.0.1").await;
    assert!(body.contains("\"count\":0"), "{body}");
    let (mut s, rep) = socks5_connect(st.socks, SocksTarget::V4(ECHO), 443).await;
    assert_eq!(rep, 0, "the default tunnel serves the address again");
    echo_once(&mut s).await;
    // Another address is never affected.
    assert_eq!(
        control(st.control, "POST", "/identity-required/10.77.0.10")
            .await
            .0,
        200
    );
    let (mut s, rep) = socks5_connect(st.socks, SocksTarget::V4(ECHO), 443).await;
    assert_eq!(rep, 0);
    echo_once(&mut s).await;
    for bad in [
        "/identity-required/",
        "/identity-required/box",
        "/identity-required/::1",
    ] {
        assert_eq!(control(st.control, "POST", bad).await.0, 400, "{bad}");
    }
}
