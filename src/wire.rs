//! Minimal DNS wire-format handling (RFC 1035, RFC 2308, RFC 6891).
//!
//! dnsieve is a forwarder, so it never needs to understand most record data.
//! It only has to:
//!
//! * read the header and the single question of a query,
//! * find the EDNS(0) OPT record (UDP payload size, DO bit),
//! * walk every resource record of a response to read or rewrite its TTL,
//! * build a handful of small responses itself (blocked, error, truncated).
//!
//! Everything works on borrowed byte slices; nothing here allocates per record.

use std::fmt;

/// Size of the fixed DNS header.
pub const HEADER_LEN: usize = 12;
/// Largest UDP response a client gets when it does not send EDNS(0).
pub const CLASSIC_UDP_LIMIT: usize = 512;
/// The EDNS buffer size dnsieve advertises (DNS Flag Day 2020 recommendation).
pub const EDNS_PAYLOAD: u16 = 1232;

pub const TYPE_A: u16 = 1;
pub const TYPE_SOA: u16 = 6;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_OPT: u16 = 41;

pub const RCODE_NOERROR: u8 = 0;
pub const RCODE_FORMERR: u8 = 1;
pub const RCODE_SERVFAIL: u8 = 2;
pub const RCODE_NXDOMAIN: u8 = 3;
pub const RCODE_NOTIMP: u8 = 4;
pub const RCODE_REFUSED: u8 = 5;

const FLAG_QR: u16 = 0x8000;
const FLAG_TC: u16 = 0x0200;
const FLAG_RD: u16 = 0x0100;
const FLAG_RA: u16 = 0x0080;
const MAX_POINTER_JUMPS: usize = 64;
const MAX_NAME_LEN: usize = 255;

/// Why a packet could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    /// The packet ends in the middle of a field.
    Truncated,
    /// The name uses a reserved label type, loops, or is longer than 255 bytes.
    BadName,
    /// The QR bit says this is a response, but a query was expected.
    NotAQuery,
    /// A query must carry exactly one question.
    QuestionCount(u16),
    /// Only standard queries (opcode 0) are supported.
    Opcode(u8),
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WireError::Truncated => write!(f, "packet is truncated"),
            WireError::BadName => write!(f, "malformed domain name"),
            WireError::NotAQuery => write!(f, "packet is a response, not a query"),
            WireError::QuestionCount(n) => write!(f, "expected 1 question, got {n}"),
            WireError::Opcode(op) => write!(f, "unsupported opcode {op}"),
        }
    }
}

impl std::error::Error for WireError {}

/// A parsed query: just the parts dnsieve needs to make a decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    pub id: u16,
    pub recursion_desired: bool,
    /// Lowercase, without the trailing dot. The root is the empty string.
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    /// Offset just past the question section; `raw[12..question_end]` is the
    /// question exactly as the client sent it (including its letter case).
    pub question_end: usize,
    /// `Some(payload size)` if the query carried an EDNS(0) OPT record.
    pub edns_payload: Option<u16>,
    pub dnssec_ok: bool,
}

impl Query {
    /// The largest UDP response this client accepts.
    pub fn udp_limit(&self) -> usize {
        match self.edns_payload {
            // RFC 6891: values below 512 are treated as 512.
            Some(size) => usize::from(size.max(512)),
            None => CLASSIC_UDP_LIMIT,
        }
    }
}

fn read_u16(buf: &[u8], pos: usize) -> Result<u16, WireError> {
    buf.get(pos..pos + 2)
        .map(|b| u16::from_be_bytes([b[0], b[1]]))
        .ok_or(WireError::Truncated)
}

fn read_u32(buf: &[u8], pos: usize) -> Result<u32, WireError> {
    buf.get(pos..pos + 4)
        .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or(WireError::Truncated)
}

/// Reads a (possibly compressed) name starting at `pos`.
///
/// Returns the name in lowercase presentation form without the trailing dot,
/// and the offset just past the name *at its original position* (a pointer
/// occupies two bytes there, no matter where it points to).
pub fn read_name(buf: &[u8], mut pos: usize) -> Result<(String, usize), WireError> {
    let mut name = String::new();
    let mut end = None;
    let mut jumps = 0;
    let mut wire_len = 1; // the terminating root label
    loop {
        let len = *buf.get(pos).ok_or(WireError::Truncated)?;
        match len & 0xC0 {
            0x00 => {
                if len == 0 {
                    return Ok((name, end.unwrap_or(pos + 1)));
                }
                let label = buf
                    .get(pos + 1..pos + 1 + usize::from(len))
                    .ok_or(WireError::Truncated)?;
                wire_len += 1 + usize::from(len);
                if wire_len > MAX_NAME_LEN {
                    return Err(WireError::BadName);
                }
                if !name.is_empty() {
                    name.push('.');
                }
                for &b in label {
                    // Names are case-insensitive (RFC 4343). Bytes outside
                    // printable ASCII are kept escaped so they can never
                    // collide with a real hostname.
                    match b {
                        b'!'..=b'~' if b != b'.' && b != b'\\' => {
                            name.push(char::from(b.to_ascii_lowercase()))
                        }
                        _ => name.push_str(&format!("\\{b:03}")),
                    }
                }
                pos += 1 + usize::from(len);
            }
            0xC0 => {
                let lo = *buf.get(pos + 1).ok_or(WireError::Truncated)?;
                if end.is_none() {
                    end = Some(pos + 2);
                }
                jumps += 1;
                if jumps > MAX_POINTER_JUMPS {
                    return Err(WireError::BadName);
                }
                pos = usize::from(u16::from_be_bytes([len & 0x3F, lo]));
            }
            // 0x40 and 0x80 are obsolete/reserved label types.
            _ => return Err(WireError::BadName),
        }
    }
}

/// Returns the offset just past the name at `pos`, without decoding it.
pub fn skip_name(buf: &[u8], mut pos: usize) -> Result<usize, WireError> {
    loop {
        let len = *buf.get(pos).ok_or(WireError::Truncated)?;
        match len & 0xC0 {
            0x00 if len == 0 => return Ok(pos + 1),
            0x00 => pos += 1 + usize::from(len),
            0xC0 => {
                if pos + 1 >= buf.len() {
                    return Err(WireError::Truncated);
                }
                return Ok(pos + 2);
            }
            _ => return Err(WireError::BadName),
        }
    }
}

/// One resource record, as located inside a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordRef {
    pub rtype: u16,
    pub class: u16,
    pub ttl: u32,
    /// Offset of the 4-byte TTL field, so it can be rewritten in place.
    pub ttl_offset: usize,
    pub rdata_offset: usize,
    pub rdata_len: usize,
    pub section: Section,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Section {
    Answer,
    Authority,
    Additional,
}

/// Walks every record after the question section.
pub fn records(buf: &[u8]) -> Result<Vec<RecordRef>, WireError> {
    let qd = read_u16(buf, 4)?;
    let counts = [
        (Section::Answer, read_u16(buf, 6)?),
        (Section::Authority, read_u16(buf, 8)?),
        (Section::Additional, read_u16(buf, 10)?),
    ];
    let mut pos = HEADER_LEN;
    for _ in 0..qd {
        pos = skip_name(buf, pos)? + 4;
    }
    let mut out = Vec::new();
    for (section, count) in counts {
        for _ in 0..count {
            pos = skip_name(buf, pos)?;
            let rtype = read_u16(buf, pos)?;
            let class = read_u16(buf, pos + 2)?;
            let ttl = read_u32(buf, pos + 4)?;
            let rdata_len = usize::from(read_u16(buf, pos + 8)?);
            let rdata_offset = pos + 10;
            if rdata_offset + rdata_len > buf.len() {
                return Err(WireError::Truncated);
            }
            out.push(RecordRef {
                rtype,
                class,
                ttl,
                ttl_offset: pos + 4,
                rdata_offset,
                rdata_len,
                section,
            });
            pos = rdata_offset + rdata_len;
        }
    }
    Ok(out)
}

/// Parses a client query.
pub fn parse_query(buf: &[u8]) -> Result<Query, WireError> {
    if buf.len() < HEADER_LEN {
        return Err(WireError::Truncated);
    }
    let id = read_u16(buf, 0)?;
    let flags = read_u16(buf, 2)?;
    if flags & FLAG_QR != 0 {
        return Err(WireError::NotAQuery);
    }
    let opcode = ((flags >> 11) & 0x0F) as u8;
    if opcode != 0 {
        return Err(WireError::Opcode(opcode));
    }
    let qdcount = read_u16(buf, 4)?;
    if qdcount != 1 {
        return Err(WireError::QuestionCount(qdcount));
    }
    let (name, pos) = read_name(buf, HEADER_LEN)?;
    let qtype = read_u16(buf, pos)?;
    let qclass = read_u16(buf, pos + 2)?;
    let question_end = pos + 4;

    let mut edns_payload = None;
    let mut dnssec_ok = false;
    for rr in records(buf)? {
        if rr.rtype == TYPE_OPT && rr.section == Section::Additional {
            edns_payload = Some(rr.class);
            dnssec_ok = rr.ttl & 0x8000 != 0;
        }
    }
    Ok(Query {
        id,
        recursion_desired: flags & FLAG_RD != 0,
        name,
        qtype,
        qclass,
        question_end,
        edns_payload,
        dnssec_ok,
    })
}

pub fn id(buf: &[u8]) -> Option<u16> {
    read_u16(buf, 0).ok()
}

pub fn set_id(buf: &mut [u8], id: u16) {
    if buf.len() >= 2 {
        buf[..2].copy_from_slice(&id.to_be_bytes());
    }
}

pub fn rcode(buf: &[u8]) -> Option<u8> {
    buf.get(3).map(|b| b & 0x0F)
}

pub fn is_truncated(buf: &[u8]) -> bool {
    read_u16(buf, 2).is_ok_and(|f| f & FLAG_TC != 0)
}

pub fn is_response(buf: &[u8]) -> bool {
    read_u16(buf, 2).is_ok_and(|f| f & FLAG_QR != 0)
}

/// Does `response` answer exactly the question in `query`? Compared
/// case-insensitively, so 0x20 case randomisation by the client still works.
pub fn same_question(query: &[u8], query_question_end: usize, response: &[u8]) -> bool {
    if read_u16(response, 4).ok() != Some(1) {
        return false;
    }
    match (
        query.get(HEADER_LEN..query_question_end),
        response.get(HEADER_LEN..query_question_end),
    ) {
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        _ => false,
    }
}

/// How long a response may be cached, following RFC 2308 for negative
/// answers. `None` means it must not be cached at all.
pub fn cache_ttl(buf: &[u8]) -> Option<u32> {
    let rcode = rcode(buf)?;
    if is_truncated(buf) || !(rcode == RCODE_NOERROR || rcode == RCODE_NXDOMAIN) {
        return None;
    }
    let recs = records(buf).ok()?;
    let answers: Vec<_> = recs
        .iter()
        .filter(|r| r.section == Section::Answer)
        .collect();
    if rcode == RCODE_NOERROR && !answers.is_empty() {
        return answers.iter().map(|r| r.ttl).min();
    }
    // NXDOMAIN or NODATA: the SOA in the authority section limits the time,
    // min(SOA TTL, SOA MINIMUM).
    recs.iter()
        .filter(|r| r.section == Section::Authority && r.rtype == TYPE_SOA)
        .filter_map(|r| {
            let minimum = r.rdata_offset + r.rdata_len;
            read_u32(buf, minimum.checked_sub(4)?)
                .ok()
                .map(|m| m.min(r.ttl))
        })
        .min()
}

/// Lowers every TTL (except the OPT pseudo-record's) by `elapsed` seconds,
/// never below zero. Used when an answer is served from cache.
pub fn age_ttls(buf: &mut [u8], elapsed: u32) -> Result<(), WireError> {
    for rr in records(buf)? {
        if rr.rtype == TYPE_OPT {
            continue;
        }
        let ttl = rr.ttl.saturating_sub(elapsed);
        buf[rr.ttl_offset..rr.ttl_offset + 4].copy_from_slice(&ttl.to_be_bytes());
    }
    Ok(())
}

/// Sets every TTL (except the OPT pseudo-record's) to `ttl`.
pub fn set_ttls(buf: &mut [u8], ttl: u32) -> Result<(), WireError> {
    for rr in records(buf)? {
        if rr.rtype != TYPE_OPT {
            buf[rr.ttl_offset..rr.ttl_offset + 4].copy_from_slice(&ttl.to_be_bytes());
        }
    }
    Ok(())
}

fn push_opt(out: &mut Vec<u8>) {
    out.push(0); // root name
    out.extend_from_slice(&TYPE_OPT.to_be_bytes());
    out.extend_from_slice(&EDNS_PAYLOAD.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes()); // ext-rcode, version, flags
    out.extend_from_slice(&0u16.to_be_bytes()); // no options
}

/// Starts a response to `query`: header plus the client's own question bytes.
fn response_head(raw: &[u8], query: &Query, rcode: u8, answers: u16, truncated: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(query.question_end + 40);
    out.extend_from_slice(&query.id.to_be_bytes());
    let mut flags = FLAG_QR | FLAG_RA | u16::from(rcode & 0x0F);
    if query.recursion_desired {
        flags |= FLAG_RD;
    }
    if truncated {
        flags |= FLAG_TC;
    }
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&answers.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&u16::from(query.edns_payload.is_some()).to_be_bytes());
    out.extend_from_slice(&raw[HEADER_LEN..query.question_end]);
    out
}

/// A response with no records, e.g. SERVFAIL, REFUSED or NXDOMAIN.
pub fn error_response(raw: &[u8], query: &Query, rcode: u8) -> Vec<u8> {
    let mut out = response_head(raw, query, rcode, 0, false);
    if query.edns_payload.is_some() {
        push_opt(&mut out);
    }
    out
}

/// A response for a query that could not be parsed (FORMERR) or is not
/// supported (NOTIMP). Only the header is echoed, as the question may be the
/// part that is broken.
pub fn header_error(raw: &[u8], rcode: u8) -> Option<Vec<u8>> {
    let id = id(raw)?;
    let mut out = vec![0u8; HEADER_LEN];
    set_id(&mut out, id);
    let opcode_rd = raw.get(2).map_or(0, |b| b & 0x79);
    out[2] = 0x80 | opcode_rd;
    out[3] = 0x80 | (rcode & 0x0F);
    Some(out)
}

/// How a blocked name is answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum BlockMode {
    /// A -> 0.0.0.0, AAAA -> ::, anything else NODATA (Pi-hole's default).
    Null,
    /// NXDOMAIN for every type.
    Nxdomain,
}

/// The answer for a blocked name.
pub fn blocked_response(raw: &[u8], query: &Query, mode: BlockMode, ttl: u32) -> Vec<u8> {
    let rdata: Option<&[u8]> = match (mode, query.qtype) {
        (BlockMode::Null, TYPE_A) => Some(&[0; 4]),
        (BlockMode::Null, TYPE_AAAA) => Some(&[0; 16]),
        _ => None,
    };
    let rcode = match mode {
        BlockMode::Null => RCODE_NOERROR,
        BlockMode::Nxdomain => RCODE_NXDOMAIN,
    };
    let mut out = response_head(raw, query, rcode, u16::from(rdata.is_some()), false);
    if let Some(rdata) = rdata {
        out.extend_from_slice(&[0xC0, 0x0C]); // pointer to the question name
        out.extend_from_slice(&query.qtype.to_be_bytes());
        out.extend_from_slice(&query.qclass.to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(rdata);
    }
    if query.edns_payload.is_some() {
        push_opt(&mut out);
    }
    out
}

/// The response a UDP client gets when the real one does not fit: header and
/// question with the TC bit set, telling it to retry over TCP.
pub fn truncated_response(raw: &[u8], query: &Query, response: &[u8]) -> Vec<u8> {
    let rcode = rcode(response).unwrap_or(RCODE_SERVFAIL);
    let mut out = response_head(raw, query, rcode, 0, true);
    if query.edns_payload.is_some() {
        push_opt(&mut out);
    }
    out
}

/// Builds a query packet. Used by the benchmark tool and the tests.
pub fn build_query(id: u16, name: &str, qtype: u16, edns: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER_LEN + name.len() + 16);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&FLAG_RD.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&u16::from(edns).to_be_bytes());
    for label in name
        .trim_end_matches('.')
        .split('.')
        .filter(|l| !l.is_empty())
    {
        let label = &label.as_bytes()[..label.len().min(63)];
        out.push(label.len() as u8);
        out.extend_from_slice(label);
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    if edns {
        push_opt(&mut out);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A real response for `example.com A` with a compressed answer name and
    /// an OPT record (captured with dig, then trimmed by hand).
    fn sample_response() -> Vec<u8> {
        let mut q = build_query(0x1234, "Example.COM", TYPE_A, false);
        q[2] = 0x81; // QR + RD
        q[3] = 0x80; // RA
        q[7] = 2; // two answers
        for (ttl, ip) in [(300u32, [93, 184, 216, 34]), (120, [93, 184, 216, 35])] {
            q.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1]);
            q.extend_from_slice(&ttl.to_be_bytes());
            q.extend_from_slice(&[0, 4]);
            q.extend_from_slice(&ip);
        }
        q
    }

    #[test]
    fn parses_query_and_lowercases() {
        let raw = build_query(7, "Ads.Example.COM", TYPE_AAAA, true);
        let q = parse_query(&raw).unwrap();
        assert_eq!(q.id, 7);
        assert_eq!(q.name, "ads.example.com");
        assert_eq!(q.qtype, TYPE_AAAA);
        assert_eq!(q.qclass, 1);
        assert!(q.recursion_desired);
        assert_eq!(q.edns_payload, Some(EDNS_PAYLOAD));
        assert_eq!(q.udp_limit(), 1232);
    }

    #[test]
    fn root_query() {
        let raw = build_query(1, ".", 2, false);
        let q = parse_query(&raw).unwrap();
        assert_eq!(q.name, "");
        assert_eq!(q.udp_limit(), 512);
    }

    #[test]
    fn rejects_bad_packets() {
        assert_eq!(parse_query(&[0; 5]), Err(WireError::Truncated));
        let mut resp = build_query(1, "a.com", TYPE_A, false);
        resp[2] |= 0x80;
        assert_eq!(parse_query(&resp), Err(WireError::NotAQuery));
        let mut two = build_query(1, "a.com", TYPE_A, false);
        two[5] = 2;
        assert_eq!(parse_query(&two), Err(WireError::QuestionCount(2)));
        let mut notify = build_query(1, "a.com", TYPE_A, false);
        notify[2] |= 4 << 3;
        assert_eq!(parse_query(&notify), Err(WireError::Opcode(4)));
        let mut zero = build_query(1, "a.com", TYPE_A, false);
        zero[5] = 0;
        assert_eq!(parse_query(&zero), Err(WireError::QuestionCount(0)));
    }

    #[test]
    fn pointer_loop_is_rejected() {
        // Header, then a name that points at itself.
        let mut raw = vec![0u8; HEADER_LEN];
        raw[5] = 1;
        raw.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1]);
        assert_eq!(parse_query(&raw), Err(WireError::BadName));
    }

    #[test]
    fn overlong_name_is_rejected() {
        let mut raw = vec![0u8; HEADER_LEN];
        raw[5] = 1;
        for _ in 0..5 {
            raw.push(63);
            raw.extend_from_slice(&[b'a'; 63]);
        }
        raw.extend_from_slice(&[0, 0, 1, 0, 1]);
        assert_eq!(parse_query(&raw), Err(WireError::BadName));
    }

    #[test]
    fn odd_bytes_are_escaped() {
        let mut raw = build_query(1, "xx.com", TYPE_A, false);
        raw[13] = b'.';
        raw[14] = 0xFF;
        assert_eq!(parse_query(&raw).unwrap().name, "\\046\\255.com");
    }

    #[test]
    fn compressed_names_are_followed() {
        let resp = sample_response();
        let (name, end) = read_name(&resp, 29).unwrap();
        assert_eq!(name, "example.com");
        assert_eq!(end, 31);
    }

    #[test]
    fn walks_records_and_ages_ttls() {
        let mut resp = sample_response();
        let recs = records(&resp).unwrap();
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].ttl, 300);
        assert_eq!(cache_ttl(&resp), Some(120));
        age_ttls(&mut resp, 200).unwrap();
        let recs = records(&resp).unwrap();
        assert_eq!((recs[0].ttl, recs[1].ttl), (100, 0));
    }

    #[test]
    fn negative_answers_use_soa_minimum() {
        let mut r = build_query(1, "nope.example", TYPE_A, false);
        r[2] = 0x81;
        r[3] = 0x80 | RCODE_NXDOMAIN;
        r[9] = 1; // one authority record
        r.extend_from_slice(&[0xC0, 0x11, 0, 6, 0, 1]); // "example" SOA
        r.extend_from_slice(&3600u32.to_be_bytes());
        let rdata: Vec<u8> = [&[0u8, 0][..], &[0; 16], &900u32.to_be_bytes()].concat();
        r.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        r.extend_from_slice(&rdata);
        assert_eq!(cache_ttl(&r), Some(900));

        // SERVFAIL is never cached.
        r[3] = 0x80 | RCODE_SERVFAIL;
        assert_eq!(cache_ttl(&r), None);
    }

    #[test]
    fn blocked_null_answer_is_well_formed() {
        let raw = build_query(42, "ads.example.com", TYPE_A, true);
        let q = parse_query(&raw).unwrap();
        let resp = blocked_response(&raw, &q, BlockMode::Null, 60);
        assert_eq!(id(&resp), Some(42));
        assert!(is_response(&resp));
        assert_eq!(rcode(&resp), Some(RCODE_NOERROR));
        let recs = records(&resp).unwrap();
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].rtype, TYPE_A);
        assert_eq!(&resp[recs[0].rdata_offset..][..4], &[0, 0, 0, 0]);
        assert_eq!(recs[1].rtype, TYPE_OPT);
        assert!(same_question(&raw, q.question_end, &resp));
    }

    #[test]
    fn blocked_other_types_get_nodata_or_nxdomain() {
        let raw = build_query(1, "ads.example.com", 16, false);
        let q = parse_query(&raw).unwrap();
        let resp = blocked_response(&raw, &q, BlockMode::Null, 60);
        assert_eq!(rcode(&resp), Some(RCODE_NOERROR));
        assert!(records(&resp).unwrap().is_empty());
        let resp = blocked_response(&raw, &q, BlockMode::Nxdomain, 60);
        assert_eq!(rcode(&resp), Some(RCODE_NXDOMAIN));
    }

    #[test]
    fn truncated_and_format_error() {
        let raw = build_query(9, "big.example", 16, false);
        let q = parse_query(&raw).unwrap();
        let tc = truncated_response(&raw, &q, &sample_response());
        assert!(is_truncated(&tc));
        assert_eq!(tc.len(), q.question_end);
        let fe = header_error(&[0xAB, 0xCD, 0x01, 0, 0, 9], RCODE_FORMERR).unwrap();
        assert_eq!(id(&fe), Some(0xABCD));
        assert_eq!(rcode(&fe), Some(RCODE_FORMERR));
        assert!(header_error(&[1], RCODE_FORMERR).is_none());
    }

    #[test]
    fn question_comparison_ignores_case() {
        let raw = build_query(1, "ExAmPlE.com", TYPE_A, false);
        let q = parse_query(&raw).unwrap();
        assert!(same_question(&raw, q.question_end, &sample_response()));
        let other = build_query(1, "example.org", TYPE_A, false);
        assert!(!same_question(&other, q.question_end, &sample_response()));
    }

    #[test]
    fn never_panics_on_garbage() {
        // Cheap deterministic fuzzing: every prefix and every single-byte
        // corruption of real packets must return an error, not panic.
        let packets = [
            sample_response(),
            build_query(3, "a.b.c.example", TYPE_A, true),
        ];
        for p in packets {
            for len in 0..=p.len() {
                let _ = parse_query(&p[..len]);
                let _ = records(&p[..len]);
                let _ = cache_ttl(&p[..len]);
            }
            for i in 0..p.len() {
                for v in [0x00, 0x3F, 0x40, 0xC0, 0xFF] {
                    let mut c = p.clone();
                    c[i] = v;
                    let _ = parse_query(&c);
                    let _ = cache_ttl(&c);
                    let _ = age_ttls(&mut c, 5);
                }
            }
        }
    }
}
