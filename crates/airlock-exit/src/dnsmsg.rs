//! The DNS wire format, as much as the exit needs: read the box's question,
//! build the exit's own upstream query (never the box's bytes), read the
//! upstream's A records (following CNAMEs) and TTLs, and build the answer
//! sent back to the box. RFC 1035.

use std::fmt;
use std::net::Ipv4Addr;

pub const QTYPE_A: u16 = 1;
pub const QTYPE_CNAME: u16 = 5;
pub const QTYPE_SOA: u16 = 6;
pub const QTYPE_AAAA: u16 = 28;
pub const QCLASS_IN: u16 = 1;

pub const RCODE_NOERROR: u8 = 0;
pub const RCODE_FORMERR: u8 = 1;
pub const RCODE_SERVFAIL: u8 = 2;
pub const RCODE_NXDOMAIN: u8 = 3;
pub const RCODE_NOTIMP: u8 = 4;
pub const RCODE_REFUSED: u8 = 5;

/// At most this many A records go back to the box, so a UDP answer stays
/// well under 512 bytes.
pub const MAX_ANSWERS: usize = 12;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError(pub &'static str);

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

/// A question from the box.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    pub id: u16,
    pub opcode: u8,
    pub rd: bool,
    /// Lower case, no trailing dot; `""` for the root.
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    /// The question section as the box sent it (kept for the answer, so
    /// 0x20 case randomisation survives).
    pub question: Vec<u8>,
}

/// What an upstream said about a name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub rcode: u8,
    /// A records of the name or of its CNAME chain, with their TTLs.
    pub addrs: Vec<(Ipv4Addr, u32)>,
    /// Smallest TTL over the A records and the CNAMEs leading to them.
    pub ttl: Option<u32>,
    /// For a negative answer: min(SOA TTL, SOA minimum) from the authority
    /// section (RFC 2308).
    pub negative_ttl: Option<u32>,
}

fn u16_at(b: &[u8], at: usize) -> Result<u16, ParseError> {
    b.get(at..at + 2)
        .map(|s| u16::from_be_bytes([s[0], s[1]]))
        .ok_or(ParseError("truncated"))
}

fn u32_at(b: &[u8], at: usize) -> Result<u32, ParseError> {
    b.get(at..at + 4)
        .map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
        .ok_or(ParseError("truncated"))
}

/// Reads a (possibly compressed) name at `at`; returns it (lower case, no
/// trailing dot) and the offset just after it in the original position.
fn read_name(b: &[u8], mut at: usize) -> Result<(String, usize), ParseError> {
    let mut name = String::new();
    let mut end = None;
    let mut jumps = 0;
    loop {
        let len = *b.get(at).ok_or(ParseError("truncated name"))? as usize;
        match len & 0xc0 {
            0x00 => {
                if len == 0 {
                    let after = end.unwrap_or(at + 1);
                    return Ok((name, after));
                }
                let label = b
                    .get(at + 1..at + 1 + len)
                    .ok_or(ParseError("truncated label"))?;
                if !name.is_empty() {
                    name.push('.');
                }
                for &c in label {
                    // Keep names printable for the log; anything odd is
                    // escaped rather than trusted.
                    if c.is_ascii_alphanumeric() || c == b'-' || c == b'_' {
                        name.push(c.to_ascii_lowercase() as char);
                    } else {
                        name.push_str(&format!("\\{c:03}"));
                    }
                }
                if name.len() > 1024 {
                    return Err(ParseError("name too long"));
                }
                at += 1 + len;
            }
            0xc0 => {
                let ptr = (u16_at(b, at)? & 0x3fff) as usize;
                if end.is_none() {
                    end = Some(at + 2);
                }
                jumps += 1;
                if jumps > 32 || ptr >= b.len() {
                    return Err(ParseError("bad compression pointer"));
                }
                at = ptr;
            }
            _ => return Err(ParseError("bad label type")),
        }
    }
}

/// The 12-byte header's ID, if the message has one.
pub fn message_id(b: &[u8]) -> Option<u16> {
    u16_at(b, 0).ok()
}

/// Reads the box's query: exactly one question, QR clear.
pub fn parse_query(b: &[u8]) -> Result<Query, ParseError> {
    if b.len() < 12 {
        return Err(ParseError("short header"));
    }
    let id = u16_at(b, 0)?;
    let flags = u16_at(b, 2)?;
    if flags & 0x8000 != 0 {
        return Err(ParseError("not a query"));
    }
    if u16_at(b, 4)? != 1 {
        return Err(ParseError("not exactly one question"));
    }
    let (name, after) = read_name(b, 12)?;
    let qtype = u16_at(b, after)?;
    let qclass = u16_at(b, after + 2)?;
    Ok(Query {
        id,
        opcode: ((flags >> 11) & 0x0f) as u8,
        rd: flags & 0x0100 != 0,
        name,
        qtype,
        qclass,
        question: b[12..after + 4].to_vec(),
    })
}

fn push_name(out: &mut Vec<u8>, name: &str) {
    for label in name.split('.').filter(|l| !l.is_empty()) {
        let l = &label.as_bytes()[..label.len().min(63)];
        out.push(l.len() as u8);
        out.extend_from_slice(l);
    }
    out.push(0);
}

/// The exit's own query for `name` (ID 0 as RFC 8484 suggests, RD set, no
/// EDNS options): nothing from the box's packet goes upstream except the
/// name.
pub fn build_query(name: &str, qtype: u16) -> Vec<u8> {
    build_query_with_id(0, name, qtype)
}

pub fn build_query_with_id(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + name.len());
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    push_name(&mut out, name);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&QCLASS_IN.to_be_bytes());
    out
}

/// The answer to the box: its ID and question, RA set, `rcode`, and one A
/// record per address (owner = the question's name, by pointer).
pub fn build_response(q: &Query, rcode: u8, addrs: &[(Ipv4Addr, u32)]) -> Vec<u8> {
    let addrs = &addrs[..addrs.len().min(MAX_ANSWERS)];
    let mut out = Vec::with_capacity(12 + q.question.len() + 16 * addrs.len());
    out.extend_from_slice(&q.id.to_be_bytes());
    let flags: u16 =
        0x8000 | ((q.opcode as u16 & 0x0f) << 11) | (u16::from(q.rd) << 8) | 0x0080 | rcode as u16;
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&[0, 1]);
    out.extend_from_slice(&(addrs.len() as u16).to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&q.question);
    for (ip, ttl) in addrs {
        out.extend_from_slice(&[0xc0, 0x0c]);
        out.extend_from_slice(&QTYPE_A.to_be_bytes());
        out.extend_from_slice(&QCLASS_IN.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&[0, 4]);
        out.extend_from_slice(&ip.octets());
    }
    out
}

/// An error answer for a message whose question could not be read: the
/// header's ID and `rcode`, no question.
pub fn build_error(id: u16, rcode: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(12);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&(0x8080u16 | rcode as u16).to_be_bytes());
    out.extend_from_slice(&[0; 8]);
    out
}

/// An upstream-style response (used by test fakes): question for `name`,
/// A records for `addrs`, all with `ttl`.
pub fn upstream_response(id: u16, name: &str, rcode: u8, addrs: &[Ipv4Addr], ttl: u32) -> Vec<u8> {
    let mut question = Vec::new();
    push_name(&mut question, name);
    question.extend_from_slice(&QTYPE_A.to_be_bytes());
    question.extend_from_slice(&QCLASS_IN.to_be_bytes());
    let q = Query {
        id,
        opcode: 0,
        rd: true,
        name: name.into(),
        qtype: QTYPE_A,
        qclass: QCLASS_IN,
        question,
    };
    let with_ttl: Vec<(Ipv4Addr, u32)> = addrs.iter().map(|ip| (*ip, ttl)).collect();
    build_response(&q, rcode, &with_ttl)
}

/// Reads an upstream's response to an A query for `name`: the rcode, the A
/// records reached from `name` through CNAMEs, and the TTLs.
pub fn parse_answer(b: &[u8], name: &str) -> Result<Answer, ParseError> {
    if b.len() < 12 {
        return Err(ParseError("short header"));
    }
    let flags = u16_at(b, 2)?;
    if flags & 0x8000 == 0 {
        return Err(ParseError("not a response"));
    }
    let rcode = (flags & 0x0f) as u8;
    let qd = u16_at(b, 4)? as usize;
    let an = u16_at(b, 6)? as usize;
    let ns = u16_at(b, 8)? as usize;
    let mut at = 12;
    for _ in 0..qd {
        let (_, after) = read_name(b, at)?;
        at = after + 4;
    }
    struct Rr {
        owner: String,
        rtype: u16,
        ttl: u32,
        data_at: usize,
        data_len: usize,
    }
    let read_rrs = |count: usize, at: &mut usize| -> Result<Vec<Rr>, ParseError> {
        let mut rrs = Vec::with_capacity(count);
        for _ in 0..count {
            let (owner, after) = read_name(b, *at)?;
            let rtype = u16_at(b, after)?;
            let ttl = u32_at(b, after + 4)?;
            let data_len = u16_at(b, after + 8)? as usize;
            let data_at = after + 10;
            if data_at + data_len > b.len() {
                return Err(ParseError("truncated record"));
            }
            rrs.push(Rr {
                owner,
                rtype,
                ttl,
                data_at,
                data_len,
            });
            *at = data_at + data_len;
        }
        Ok(rrs)
    };
    let answers = read_rrs(an, &mut at)?;
    let authority = read_rrs(ns, &mut at)?;

    // Follow the CNAME chain from the queried name.
    let mut chain = vec![name.to_ascii_lowercase()];
    let mut ttl: Option<u32> = None;
    for _ in 0..16 {
        let cur = chain.last().unwrap().clone();
        let next = answers
            .iter()
            .find(|r| r.rtype == QTYPE_CNAME && r.owner == cur)
            .map(|r| read_name(b, r.data_at).map(|(n, _)| (n, r.ttl)))
            .transpose()?;
        match next {
            Some((target, t)) if !chain.contains(&target) => {
                ttl = Some(ttl.map_or(t, |m| m.min(t)));
                chain.push(target);
            }
            _ => break,
        }
    }
    let mut addrs = Vec::new();
    for r in &answers {
        if r.rtype == QTYPE_A && r.data_len == 4 && chain.contains(&r.owner) {
            let d = &b[r.data_at..r.data_at + 4];
            addrs.push((Ipv4Addr::new(d[0], d[1], d[2], d[3]), r.ttl));
            ttl = Some(ttl.map_or(r.ttl, |m| m.min(r.ttl)));
        }
    }
    if addrs.is_empty() {
        ttl = None;
    }
    let negative_ttl = authority
        .iter()
        .find(|r| r.rtype == QTYPE_SOA)
        .and_then(|r| {
            // SOA RDATA: mname, rname, serial, refresh, retry, expire, minimum.
            let (_, a) = read_name(b, r.data_at).ok()?;
            let (_, a) = read_name(b, a).ok()?;
            let minimum = u32_at(b, a + 16).ok()?;
            Some(r.ttl.min(minimum))
        });
    Ok(Answer {
        rcode,
        addrs,
        ttl,
        negative_ttl,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_roundtrip_and_response() {
        let q = build_query_with_id(0xbeef, "Api.Example.COM", QTYPE_A);
        let parsed = parse_query(&q).unwrap();
        assert_eq!(parsed.id, 0xbeef);
        assert_eq!(parsed.name, "api.example.com");
        assert_eq!(parsed.qtype, QTYPE_A);
        assert_eq!(parsed.qclass, QCLASS_IN);
        assert!(parsed.rd);
        let resp = build_response(&parsed, 0, &[([1, 2, 3, 4].into(), 30)]);
        let a = parse_answer(&resp, "api.example.com").unwrap();
        assert_eq!(a.rcode, 0);
        assert_eq!(a.addrs, vec![([1, 2, 3, 4].into(), 30)]);
        assert_eq!(a.ttl, Some(30));
        // The question is echoed as sent (case preserved).
        assert!(resp.windows(3).any(|w| w == b"Api"));
    }

    #[test]
    fn follows_cnames_and_takes_the_smallest_ttl() {
        // example.com CNAME edge.cdn.test (ttl 100); edge.cdn.test A 5.6.7.8
        // (ttl 20); an unrelated A record is ignored.
        let mut m = vec![0, 0, 0x81, 0x80, 0, 1, 0, 3, 0, 0, 0, 0];
        push_name(&mut m, "example.com");
        m.extend_from_slice(&[0, 1, 0, 1]);
        m.extend_from_slice(&[0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 100]);
        let mut target = Vec::new();
        push_name(&mut target, "edge.cdn.test");
        m.extend_from_slice(&(target.len() as u16).to_be_bytes());
        let target_at = m.len();
        m.extend_from_slice(&target);
        m.extend_from_slice(&[0xc0 | (target_at >> 8) as u8, target_at as u8]);
        m.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 20, 0, 4, 5, 6, 7, 8]);
        push_name(&mut m, "other.test");
        m.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 9, 0, 4, 9, 9, 9, 9]);
        let a = parse_answer(&m, "example.com").unwrap();
        assert_eq!(a.addrs, vec![([5, 6, 7, 8].into(), 20)]);
        assert_eq!(a.ttl, Some(20));
    }

    #[test]
    fn negative_ttl_from_soa() {
        let mut m = vec![0, 0, 0x81, 0x83, 0, 1, 0, 0, 0, 1, 0, 0];
        push_name(&mut m, "nope.test");
        m.extend_from_slice(&[0, 1, 0, 1]);
        push_name(&mut m, "test");
        m.extend_from_slice(&[0, 6, 0, 1, 0, 0, 3, 0x84]); // ttl 900
        let mut rdata = Vec::new();
        push_name(&mut rdata, "ns.test");
        push_name(&mut rdata, "admin.test");
        for v in [1u32, 2, 3, 4, 60] {
            rdata.extend_from_slice(&v.to_be_bytes());
        }
        m.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        m.extend_from_slice(&rdata);
        let a = parse_answer(&m, "nope.test").unwrap();
        assert_eq!(a.rcode, RCODE_NXDOMAIN);
        assert!(a.addrs.is_empty());
        assert_eq!(a.negative_ttl, Some(60));
    }

    #[test]
    fn rejects_garbage_and_pointer_loops() {
        assert!(parse_query(&[0; 5]).is_err());
        let mut loop_msg = vec![0, 0, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0];
        loop_msg.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
        assert!(parse_answer(&loop_msg, "x").is_err());
        let mut response = build_query("a.test", QTYPE_A);
        response[2] |= 0x80;
        assert!(parse_query(&response).is_err(), "a response is not a query");
    }

    #[test]
    fn answers_are_capped() {
        let q = parse_query(&build_query_with_id(1, "many.test", QTYPE_A)).unwrap();
        let addrs: Vec<(Ipv4Addr, u32)> = (0..40).map(|i| ([1, 1, 1, i].into(), 5)).collect();
        let resp = build_response(&q, 0, &addrs);
        assert!(resp.len() < 512);
        assert_eq!(
            parse_answer(&resp, "many.test").unwrap().addrs.len(),
            MAX_ANSWERS
        );
    }

    #[test]
    fn error_answer_keeps_the_id() {
        let e = build_error(0x1234, RCODE_FORMERR);
        assert_eq!(&e[..2], &[0x12, 0x34]);
        assert_eq!(e[3] & 0x0f, RCODE_FORMERR);
        assert_eq!(e[2] & 0x80, 0x80);
    }
}
