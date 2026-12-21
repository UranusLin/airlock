//! `airlock-exit` must never open a direct connection, run a program, or
//! resolve a name on the host for box traffic. This test reads every source
//! file of the crate, removes comments, the contents of string and character
//! literals, and every item marked `#[cfg(test)]` (matched by braces, wherever
//! it is in the file), and fails on any construct that could.
//!
//! `UdpSocket` is allowed in one module only, `src/udp.rs`, and only to
//! answer. The rule implemented there:
//! - no `.connect(`, and no connected send (`.send(`, `try_send(`,
//!   `poll_send(`);
//! - every `send_to(` / `try_send_to(` / `poll_send_to(` has the identifier
//!   `peer` as its last argument;
//! - `peer` is bound only by a `let` statement that contains `recv_from` (the
//!   sender of the datagram being answered): any other `let` binding `peer`,
//!   a `peer =` assignment, a `peer:` parameter, field or ascription, and a
//!   closure parameter `|peer` are refused.
//!
//! Limit: a `match` arm pattern that binds `peer` from something other than
//! `recv_from` is not detected; the module is small enough to review by eye.
//!
//! `dangerous` (rustls's API for replacing certificate verification) is
//! forbidden everywhere.

use std::fs;
use std::path::Path;

/// Forbidden anywhere in non-test code (after whitespace around `::` is
/// removed).
const FORBIDDEN: &[&str] = &[
    "TcpStream::connect",
    "TcpStream>::connect",
    "TcpSocket",
    "lookup_host",
    "ToSocketAddrs",
    "to_socket_addrs",
    "getaddrinfo",
    "gethostbyname",
    "reqwest",
    "hyper",
    "ureq",
    "socket2",
    "hickory_resolver",
    "trust_dns_resolver",
    "libc::connect",
    "libc::socket",
    "libc::sendto",
    "libc::sendmsg",
    "process::Command",
    "Command::new",
    "dangerous",
];

/// Identifiers forbidden as whole words (catches `use std::process::{Command}`).
const FORBIDDEN_WORDS: &[&str] = &["Command", "TcpSocket", "socket2"];

/// The one module where `UdpSocket` may appear.
const UDP_MODULE: &str = "udp.rs";

/// Sends that need no destination (a connected socket); never in the UDP
/// module.
const CONNECTED_SENDS: &[&str] = &[".connect(", ".send(", "try_send(", "poll_send("];

/// Sends with a destination; the last argument must be `peer`.
const ADDRESSED_SENDS: &[&str] = &["send_to("];

/// Names that must not be renamed by `use … as` or hidden behind `type`.
const NO_ALIAS: &[&str] = &[
    "TcpStream",
    "TcpSocket",
    "UdpSocket",
    "Command",
    "connect",
    "lookup_host",
    "to_socket_addrs",
    "ToSocketAddrs",
    "socket",
    "sendto",
    "getaddrinfo",
];

/// Names a `use libc::…` may not bring in.
const LIBC_NET: &[&str] = &["connect", "socket", "sendto", "sendmsg", "getaddrinfo"];

/// Crates that open connections or resolve names on their own; none may be a
/// dependency in any section (normal, dev, build, target-specific, workspace).
const FORBIDDEN_CRATES: &[&str] = &[
    "reqwest",
    "hyper",
    "hyper-util",
    "ureq",
    "isahc",
    "surf",
    "curl",
    "attohttpc",
    "minreq",
    "awc",
    "socket2",
    "hickory-resolver",
    "trust-dns-resolver",
    "dns-lookup",
    "async-std",
    "async-net",
    "smol",
    "tokio-tungstenite",
];

// ------------------------------------------------------------------ lexing

fn is_ident(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Replaces comments with spaces and the contents of string, raw-string and
/// character literals with nothing (the quotes stay). Newlines are kept, so
/// line numbers do not move.
fn clean(src: &str) -> String {
    let c: Vec<char> = src.chars().collect();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    let keep_newlines = |out: &mut String, s: &[char]| {
        for &ch in s {
            if ch == '\n' {
                out.push('\n');
            }
        }
    };
    while i < c.len() {
        let prev_ident = i > 0 && is_ident(c[i - 1]);
        // line comment
        if c[i] == '/' && c.get(i + 1) == Some(&'/') {
            while i < c.len() && c[i] != '\n' {
                i += 1;
            }
            continue;
        }
        // block comment (nested)
        if c[i] == '/' && c.get(i + 1) == Some(&'*') {
            let start = i;
            let mut depth = 0;
            while i < c.len() {
                if c[i] == '/' && c.get(i + 1) == Some(&'*') {
                    depth += 1;
                    i += 2;
                } else if c[i] == '*' && c.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            keep_newlines(&mut out, &c[start..i.min(c.len())]);
            out.push(' ');
            continue;
        }
        // raw string: r"…", r#"…"#, br#"…"#
        let raw_at = if c[i] == 'r' && !prev_ident {
            Some(i + 1)
        } else if c[i] == 'b' && c.get(i + 1) == Some(&'r') && !prev_ident {
            Some(i + 2)
        } else {
            None
        };
        if let Some(mut j) = raw_at {
            let mut hashes = 0;
            while c.get(j) == Some(&'#') {
                hashes += 1;
                j += 1;
            }
            if c.get(j) == Some(&'"') {
                let start = j + 1;
                let mut k = start;
                loop {
                    if k >= c.len() {
                        break;
                    }
                    if c[k] == '"' && (0..hashes).all(|h| c.get(k + 1 + h) == Some(&'#')) {
                        break;
                    }
                    k += 1;
                }
                out.push_str("\"\"");
                keep_newlines(&mut out, &c[start..k.min(c.len())]);
                i = (k + 1 + hashes).min(c.len());
                continue;
            }
        }
        // string (also b"…")
        if c[i] == '"' {
            let start = i + 1;
            let mut k = start;
            while k < c.len() && c[k] != '"' {
                if c[k] == '\\' {
                    k += 1;
                }
                k += 1;
            }
            out.push_str("\"\"");
            keep_newlines(&mut out, &c[start..k.min(c.len())]);
            i = (k + 1).min(c.len());
            continue;
        }
        // character literal, not a lifetime
        if c[i] == '\'' {
            if c.get(i + 1) == Some(&'\\') {
                let mut k = i + 2;
                while k < c.len() && c[k] != '\'' {
                    k += 1;
                }
                out.push_str("''");
                i = (k + 1).min(c.len());
                continue;
            }
            if c.get(i + 2) == Some(&'\'') {
                out.push_str("''");
                i += 3;
                continue;
            }
        }
        out.push(c[i]);
        i += 1;
    }
    out
}

/// Removes every item marked `#[cfg(test)]` (the attribute, further
/// attributes, and the item up to its matching `}` or `;`). Works on
/// [`clean`]ed code, so braces in strings and comments do not count.
fn strip_cfg_test(code: &str) -> String {
    let c: Vec<char> = code.chars().collect();
    let mut out = String::with_capacity(code.len());
    let mut i = 0;
    while i < c.len() {
        if c[i] == '#'
            && c.get(i + 1) == Some(&'[')
            && let Some(end) = attr_end(&c, i)
        {
            let inner: String = c[i + 2..end]
                .iter()
                .filter(|ch| !ch.is_whitespace())
                .collect();
            if inner == "cfg(test)" {
                let item_end = item_end(&c, end + 1);
                for &ch in &c[i..item_end] {
                    if ch == '\n' {
                        out.push('\n');
                    }
                }
                i = item_end;
                continue;
            }
        }
        out.push(c[i]);
        i += 1;
    }
    out
}

/// Index of the `]` closing the attribute that starts at `start` (`#[`).
fn attr_end(c: &[char], start: usize) -> Option<usize> {
    let mut depth = 0;
    for (k, &ch) in c.iter().enumerate().skip(start + 1) {
        match ch {
            '[' => depth += 1,
            ']' => {
                depth -= 1;
                if depth == 0 {
                    return Some(k);
                }
            }
            _ => {}
        }
    }
    None
}

/// End (exclusive) of the item starting at `from`: skips further attributes,
/// then runs to the first `;` outside braces or to the brace matching the
/// first `{`.
fn item_end(c: &[char], from: usize) -> usize {
    let mut k = from;
    loop {
        while k < c.len() && c[k].is_whitespace() {
            k += 1;
        }
        if c.get(k) == Some(&'#') && c.get(k + 1) == Some(&'[') {
            match attr_end(c, k) {
                Some(e) => k = e + 1,
                None => return c.len(),
            }
        } else {
            break;
        }
    }
    let mut depth = 0;
    while k < c.len() {
        match c[k] {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return k + 1;
                }
            }
            ';' if depth == 0 => return k + 1,
            _ => {}
        }
        k += 1;
    }
    c.len()
}

/// Removes whitespace around `::` (so `TcpStream :: connect` matches).
fn normalize(code: &str) -> String {
    let mut s = code.to_string();
    loop {
        let t = s
            .replace(" ::", "::")
            .replace(":: ", "::")
            .replace("\n::", "::")
            .replace("::\n", "::")
            .replace("\t::", "::")
            .replace("::\t", "::");
        if t == s {
            return s;
        }
        s = t;
    }
}

fn has_word(code: &str, word: &str) -> bool {
    code.match_indices(word).any(|(at, _)| {
        let before = code[..at].chars().next_back();
        let after = code[at + word.len()..].chars().next();
        !before.is_some_and(is_ident) && !after.is_some_and(is_ident)
    })
}

/// Statements starting with `keyword` (as a word), up to the next `;`.
fn statements<'a>(code: &'a str, keyword: &str) -> Vec<(usize, &'a str)> {
    let mut out = Vec::new();
    for (at, _) in code.match_indices(keyword) {
        let before = code[..at].chars().next_back();
        let after = code[at + keyword.len()..].chars().next();
        if before.is_some_and(is_ident) || !after.is_some_and(char::is_whitespace) {
            continue;
        }
        let end = code[at..].find(';').map_or(code.len(), |e| at + e);
        out.push((at, &code[at..end]));
    }
    out
}

fn line_of(code: &str, at: usize) -> usize {
    code[..at].matches('\n').count() + 1
}

/// Every forbidden construct in one source file's non-test code.
fn scan(name: &str, src: &str) -> Vec<String> {
    let code = normalize(&strip_cfg_test(&clean(src)));
    let mut hits = Vec::new();
    let mut hit = |at: usize, what: String| {
        hits.push(format!("{name}:{}: {what}", line_of(&code, at)));
    };
    for f in FORBIDDEN {
        for (at, _) in code.match_indices(f) {
            hit(at, format!("`{f}`"));
        }
    }
    for w in FORBIDDEN_WORDS {
        if has_word(&code, w) {
            hit(code.find(w).unwrap_or(0), format!("identifier `{w}`"));
        }
    }
    let udp_allowed = Path::new(name).file_name().is_some_and(|f| f == UDP_MODULE);
    if !udp_allowed {
        for (at, _) in code.match_indices("UdpSocket") {
            hit(at, format!("`UdpSocket` outside {UDP_MODULE}"));
        }
    } else {
        for (at, what) in udp_violations(&code) {
            hit(at, what);
        }
    }
    for (at, stmt) in statements(&code, "use") {
        let words: Vec<&str> = stmt
            .split(|ch: char| !is_ident(ch))
            .filter(|w| !w.is_empty())
            .collect();
        for pair in words.windows(3) {
            if pair[1] == "as" && pair[2] != "_" && NO_ALIAS.contains(&pair[0]) {
                hit(at, format!("alias `{} as {}`", pair[0], pair[2]));
            }
        }
        if words.contains(&"libc") {
            for n in LIBC_NET {
                if words.contains(n) {
                    hit(at, format!("`use libc` bringing in `{n}`"));
                }
            }
        }
    }
    for (at, stmt) in statements(&code, "type") {
        // `type T = tokio::net::TcpStream;` renames the type itself; a type
        // that merely uses it (`Arc<dyn Fn(&TcpStream)>`) is fine.
        let rhs: String = stmt
            .split_once('=')
            .map_or("", |(_, r)| r)
            .chars()
            .filter(|ch| !ch.is_whitespace())
            .collect();
        let path = rhs.split('<').next().unwrap_or("");
        let is_path = path.chars().all(|ch| is_ident(ch) || ch == ':');
        let last = path.rsplit("::").next().unwrap_or("");
        if is_path && NO_ALIAS.contains(&last) {
            hit(at, format!("type alias of `{last}`"));
        }
    }
    hits
}

/// The arguments of the call whose `(` is at `open`, split at top-level
/// commas.
fn call_args(code: &str, open: usize) -> Vec<String> {
    let mut depth = 0;
    let mut args = vec![String::new()];
    for ch in code[open..].chars() {
        match ch {
            '(' | '[' | '{' => {
                depth += 1;
                if depth == 1 {
                    continue;
                }
            }
            ')' | ']' | '}' => {
                depth -= 1;
                if depth == 0 {
                    break;
                }
            }
            ',' if depth == 1 => {
                args.push(String::new());
                continue;
            }
            _ => {}
        }
        if let Some(last) = args.last_mut() {
            last.push(ch);
        }
    }
    args.into_iter().map(|a| a.trim().to_string()).collect()
}

/// Public items of the UDP module that would hand a `UdpSocket` to another
/// module (which could then `.connect(`/`.send(` it unseen by this scan): a
/// `pub fn` whose signature names it, a `pub use`/`type`/`static`/`const`
/// naming it, a `pub` field of that type, or an `impl` that converts or
/// dereferences to it.
fn udp_exports(code: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let upto = |from: usize, stops: &[char]| -> &str {
        let rest = &code[from..];
        let end = rest
            .find(|c: char| stops.contains(&c))
            .unwrap_or(rest.len());
        &rest[..end]
    };
    for (at, _) in code.match_indices("pub") {
        let before = code[..at].chars().next_back();
        let after = code[at + 3..].chars().next();
        if before.is_some_and(is_ident) || after.is_some_and(is_ident) {
            continue;
        }
        let mut rest = code[at + 3..].trim_start();
        if rest.starts_with('(') {
            rest = rest.split_once(')').map_or("", |(_, r)| r).trim_start();
        }
        let word: String = rest.chars().take_while(|c| is_ident(*c)).collect();
        let span = match word.as_str() {
            "struct" | "enum" | "mod" | "trait" | "impl" => continue,
            "fn" | "async" | "unsafe" | "extern" => upto(at, &['{', ';']),
            "use" | "type" | "static" | "const" => upto(at, &[';']),
            _ => upto(at, &[',', ')', '}', ';']),
        };
        if span.contains("UdpSocket") {
            out.push((
                at,
                format!("`UdpSocket` leaves {UDP_MODULE} through a public item"),
            ));
        }
    }
    for (at, _) in code.match_indices("impl") {
        if code[..at].chars().next_back().is_some_and(is_ident)
            || code[at + 4..].chars().next().is_some_and(is_ident)
        {
            continue;
        }
        let head = upto(at, &['{', ';']);
        if head.contains("UdpSocket")
            || ["Deref", "AsRef", "Borrow", "AsFd", "AsRawFd", "IntoRawFd"]
                .iter()
                .any(|t| has_word(head, t))
        {
            out.push((at, format!("`impl` exposing the socket in {UDP_MODULE}")));
        }
    }
    out
}

/// The UDP module may only answer the sender of a received datagram.
fn udp_violations(code: &str) -> Vec<(usize, String)> {
    let mut out = udp_exports(code);
    for s in CONNECTED_SENDS {
        for (at, _) in code.match_indices(s) {
            out.push((at, format!("`{s}` in {UDP_MODULE}")));
        }
    }
    for s in ADDRESSED_SENDS {
        for (at, _) in code.match_indices(s) {
            let args = call_args(code, at + s.len() - 1);
            if args.last().map(String::as_str) != Some("peer") {
                out.push((
                    at,
                    format!("`{s}` to something other than `peer` in {UDP_MODULE}"),
                ));
            }
        }
    }
    let allowed_lets: Vec<(usize, usize)> = statements(code, "let")
        .into_iter()
        .filter(|(_, stmt)| stmt.contains("recv_from"))
        .map(|(at, stmt)| (at, at + stmt.len()))
        .collect();
    for (at, stmt) in statements(code, "let") {
        // The pattern is what comes before the `=`.
        let pattern = stmt.split('=').next().unwrap_or("");
        if has_word(pattern, "peer") && !stmt.contains("recv_from") {
            out.push((
                at,
                format!("`peer` bound without `recv_from` in {UDP_MODULE}"),
            ));
        }
    }
    for (at, _) in code.match_indices("peer") {
        let before = code[..at].chars().next_back();
        let rest = &code[at + 4..];
        if before.is_some_and(is_ident) || rest.chars().next().is_some_and(is_ident) {
            continue;
        }
        let next = rest.trim_start();
        let in_allowed_let = allowed_lets.iter().any(|(s, e)| at >= *s && at < *e);
        if (next.starts_with(':') && !next.starts_with("::"))
            || code[..at].trim_end().ends_with('|')
            || (next.starts_with('=') && !next.starts_with("==") && !in_allowed_let)
        {
            out.push((
                at,
                format!("`peer` set other than by `recv_from` in {UDP_MODULE}"),
            ));
        }
    }
    out
}

/// Every forbidden crate named in any dependency section of a manifest.
fn scan_manifest(name: &str, toml: &str) -> Vec<String> {
    let mut hits = Vec::new();
    let mut in_deps = false;
    for (n, raw) in toml.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.starts_with('[') {
            let header = line.trim_matches(|c| c == '[' || c == ']').trim();
            let parts: Vec<&str> = header.split('.').map(str::trim).collect();
            in_deps = parts.iter().any(|p| p.ends_with("dependencies"));
            // `[dependencies.foo]` names the crate in the header.
            if let Some(pos) = parts.iter().position(|p| p.ends_with("dependencies"))
                && let Some(krate) = parts.get(pos + 1)
            {
                let krate = krate.trim_matches('"');
                if FORBIDDEN_CRATES.contains(&krate) {
                    hits.push(format!("{name}:{}: crate `{krate}`", n + 1));
                }
                in_deps = false;
            }
            continue;
        }
        if !in_deps || !line.contains('=') {
            continue;
        }
        let key = line
            .split('=')
            .next()
            .unwrap_or("")
            .trim()
            .trim_matches('"');
        if FORBIDDEN_CRATES.contains(&key) {
            hits.push(format!("{name}:{}: crate `{key}`", n + 1));
        }
        // `alias = { package = "reqwest", … }`
        if let Some(p) = line.split("package").nth(1) {
            let pkg = p
                .trim_start_matches([' ', '='])
                .trim_start_matches('"')
                .split('"')
                .next()
                .unwrap_or("");
            if FORBIDDEN_CRATES.contains(&pkg) {
                hits.push(format!("{name}:{}: crate `{pkg}` (renamed)", n + 1));
            }
        }
    }
    hits
}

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

// -------------------------------------------------------------- the checks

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
    let hits: Vec<String> = files.iter().flat_map(|(n, s)| scan(n, s)).collect();
    assert!(
        hits.is_empty(),
        "direct network use found:\n{}",
        hits.join("\n")
    );
}

#[test]
fn cargo_manifests_have_no_direct_network_crate() {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut hits = Vec::new();
    for path in [
        crate_dir.join("Cargo.toml"),
        crate_dir.join("../../Cargo.toml"),
    ] {
        let toml = fs::read_to_string(&path).unwrap();
        hits.extend(scan_manifest(&path.display().to_string(), &toml));
    }
    assert!(hits.is_empty(), "forbidden crates:\n{}", hits.join("\n"));
}

// ---------------------------------------------- the scanner checks itself

fn flagged(src: &str) -> usize {
    scan("src/x.rs", src).len()
}

#[test]
fn scanner_sees_through_strings_comments_and_formatting() {
    // `//` inside a string must not hide the rest of the line.
    assert_eq!(flagged(r#"let u = "http://x"; TcpStream::connect(a);"#), 1);
    assert_eq!(flagged("let q = '\"'; TcpStream::connect(a);"), 1);
    assert_eq!(flagged("fn f<'a>(x: &'a str) { TcpStream::connect(x) }"), 1);
    assert_eq!(flagged("TcpStream :: connect(a)"), 1);
    assert_eq!(flagged("TcpStream\n    ::connect(a)"), 1);
    assert_eq!(flagged("<TcpStream>::connect(a)"), 1);
    // Mentions in comments and literals are not code.
    assert_eq!(
        flagged("// TcpStream::connect\n/* lookup_host /* nested */ */"),
        0
    );
    assert_eq!(flagged(r#"let s = "TcpStream::connect";"#), 0);
    assert_eq!(flagged(r##"let s = r#"lookup_host("x")"#;"##), 0);
    assert_eq!(flagged("let c = '\\''; let d = 'x';"), 0);
}

#[test]
fn scanner_removes_test_items_only_by_matching_braces() {
    let src = "
        #[cfg(test)]
        mod tests { fn t() { let s = \"}\"; TcpStream::connect(a); } }
        fn after() { TcpStream::connect(b); }
        #[cfg(test)]
        fn helper() { lookup_host(x); }
        #[cfg(test)] use std::net::ToSocketAddrs;
        fn more() { to_socket_addrs(); }
    ";
    let hits = scan("src/x.rs", src);
    assert_eq!(hits.len(), 2, "{hits:?}");
    assert!(
        hits[0].contains("TcpStream::connect") && hits[0].contains(":4:"),
        "{hits:?}"
    );
    assert!(hits[1].contains("to_socket_addrs"), "{hits:?}");
}

#[test]
fn scanner_catches_aliases_processes_and_raw_sockets() {
    assert_eq!(flagged("use tokio::net::TcpStream as T; T::connect(a);"), 1);
    assert_eq!(
        flagged("use tokio::net::{TcpListener, TcpStream as Dial};"),
        1
    );
    assert_eq!(flagged("type T = tokio::net::TcpStream;"), 1);
    assert_eq!(flagged("type T = TcpStream ;"), 1);
    assert_eq!(flagged("type F = Arc<dyn Fn(&TcpStream) -> u8>;"), 0);
    assert_eq!(flagged("use std::io::Write as _;"), 0);
    assert!(flagged("use std::process::{Command, Stdio};") >= 1);
    assert!(flagged("std::process::Command::new(\"curl\")") >= 1);
    assert!(flagged("tokio::process::Command::new(\"sh\")") >= 1);
    assert!(flagged("let s = socket2::Socket::new(d, t, None);") >= 1);
    assert!(flagged("unsafe { libc::connect(fd, a, l) };") >= 1);
    assert!(flagged("use libc::{connect, sockaddr};") >= 1);
    assert_eq!(flagged("libc::getsockopt(fd, l, o, p, n)"), 0);
    // rustls's escape hatch for certificate verification.
    assert!(flagged("cfg.dangerous().set_certificate_verifier(v);") >= 1);
}

#[test]
fn udp_sockets_only_in_udp_rs_and_only_answering_the_sender() {
    let udp = |src: &str| scan("src/udp.rs", src);
    assert_eq!(flagged("let s = UdpSocket::bind(a);"), 1);
    assert_eq!(scan("src/dns.rs", "let s = UdpSocket::bind(a);").len(), 1);
    assert_eq!(udp("let s = UdpSocket::bind(a);").len(), 0);
    let answer =
        "let (n, peer) = match sock.recv_from(&mut buf).await { Ok(x) => x, Err(_) => return };
        tokio::spawn(async move { let _ = sock.send_to(&resp, peer).await; });";
    assert_eq!(udp(answer), Vec::<String>::new());
    assert_eq!(udp("s.connect(peer)").len(), 1);
    assert_eq!(udp("s.send(&b).await").len(), 1);
    assert_eq!(udp("s.try_send(&b)").len(), 1);
    assert_eq!(udp("s.send_to(&b, target).await").len(), 1);
    assert_eq!(
        udp("s.send_to(&b, \"9.9.9.9:53\".parse().unwrap())").len(),
        1
    );
    assert_eq!(udp("s.try_send_to(&b, other)").len(), 1);
    assert_eq!(udp("s.poll_send_to(cx, &b, peer)").len(), 0);
    assert!(!udp("let peer = \"1.1.1.1:53\".parse()?; s.send_to(&b, peer)").is_empty());
    assert!(!udp("fn f(peer: SocketAddr) { s.send_to(&b, peer); }").is_empty());
    assert!(
        !udp("let (n, mut peer) = s.recv_from(&mut b).await?; peer = x; s.send_to(&b, peer)")
            .is_empty()
    );
    assert!(!udp("let f = |peer| s.send_to(&b, peer);").is_empty());
}

#[test]
fn the_udp_socket_never_leaves_udp_rs() {
    let udp = |src: &str| scan("src/udp.rs", src);
    // Returning the socket lets another module connect it unseen.
    assert_eq!(
        udp(
            "pub async fn bind(a: SocketAddr) -> io::Result<UdpSocket> { UdpSocket::bind(a).await }"
        )
        .len(),
        1
    );
    assert_eq!(
        udp("pub(crate) fn get(&self, x: u8) -> &UdpSocket { &self.0 }").len(),
        1
    );
    assert_eq!(udp("pub use tokio::net::UdpSocket;").len(), 1);
    assert_eq!(udp("pub struct Bound(pub UdpSocket);").len(), 1);
    assert_eq!(udp("pub struct Bound { pub sock: UdpSocket }").len(), 1);
    assert_eq!(
        udp("impl Deref for Bound { type Target = X; fn deref(&self) -> &X { &self.0 } }").len(),
        1
    );
    assert_eq!(
        udp("impl From<Bound> for UdpSocket { fn from(b: Bound) -> Self { b.0 } }").len(),
        1
    );
    // A private field behind an opaque type is fine.
    assert_eq!(
        udp("pub struct Bound(UdpSocket);
            pub async fn bind(a: SocketAddr) -> io::Result<Bound> { Ok(Bound(UdpSocket::bind(a).await?)) }
            pub fn local_addr(b: &Bound) -> io::Result<SocketAddr> { b.0.local_addr() }"),
        Vec::<String>::new()
    );
}

#[test]
fn manifest_scanner_checks_every_dependency_section() {
    let m = |t: &str| scan_manifest("Cargo.toml", t).len();
    assert_eq!(m("[dependencies]\ntokio = \"1\"\n"), 0);
    assert_eq!(m("[dependencies]\nreqwest = \"0.12\"\n"), 1);
    assert_eq!(m("[dev-dependencies]\nhyper = \"1\"\n"), 1);
    assert_eq!(m("[build-dependencies]\nureq = \"2\"\n"), 1);
    assert_eq!(
        m("[target.'cfg(unix)'.dependencies]\nsocket2 = \"0.5\"\n"),
        1
    );
    assert_eq!(
        m("[workspace.dependencies]\nhickory-resolver = \"0.25\"\n"),
        1
    );
    assert_eq!(m("[dependencies.ureq]\nversion = \"2\"\n"), 1);
    assert_eq!(
        m("[dependencies]\nnet = { package = \"reqwest\", version = \"1\" }\n"),
        1
    );
    assert_eq!(m("[package]\nname = \"hyper\"\n"), 0);
}
