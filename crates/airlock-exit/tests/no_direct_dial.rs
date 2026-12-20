//! `airlock-exit` must never open a direct connection or resolve a name on the
//! host for box traffic. This test reads the crate's sources (outside
//! `#[cfg(test)]` modules) and fails on any call that could.

use std::fs;
use std::path::Path;

const FORBIDDEN: &[&str] = &[
    "TcpStream::connect",
    "TcpSocket",
    "UdpSocket::bind",
    "UdpSocket",
    "lookup_host",
    "ToSocketAddrs",
    "to_socket_addrs",
    "getaddrinfo",
    "reqwest",
    "hyper",
];

fn sources(dir: &Path, out: &mut Vec<(String, String)>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push((
                path.display().to_string(),
                fs::read_to_string(&path).unwrap(),
            ));
        }
    }
}

/// Removes `#[cfg(test)]` items: by convention in this crate they are the last
/// item of a file, so everything from the attribute on is test code.
fn without_tests(src: &str) -> &str {
    match src.find("#[cfg(test)]") {
        Some(i) => &src[..i],
        None => src,
    }
}

#[test]
fn no_direct_dial_or_host_resolution_in_crate() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    sources(&root, &mut files);
    assert!(
        files.len() >= 6,
        "expected the crate's modules, found {}",
        files.len()
    );
    let mut hits = Vec::new();
    for (name, src) in &files {
        for (n, line) in without_tests(src).lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            for f in FORBIDDEN {
                if code.contains(f) {
                    hits.push(format!("{name}:{}: `{f}` in: {}", n + 1, line.trim()));
                }
            }
        }
    }
    assert!(
        hits.is_empty(),
        "direct network use found:\n{}",
        hits.join("\n")
    );
}

#[test]
fn cargo_manifest_has_no_http_client() {
    let manifest =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml")).unwrap();
    let deps = manifest.split("[dev-dependencies]").next().unwrap();
    for c in ["reqwest", "hyper", "ureq", "isahc", "surf"] {
        assert!(
            !deps.contains(c),
            "{c} must not be a dependency of airlock-exit"
        );
    }
}
