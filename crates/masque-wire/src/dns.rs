//! Minimal, bounded RFC 1035 + EDNS0 DNS wire-format encoder and decoder.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Maximum DNS message size accepted over UDP with EDNS0.
pub const MAX_DNS_UDP_PACKET: usize = 4096;

/// Maximum DNS message size accepted over TCP, DoT, DoH, or DoQ.
pub const MAX_DNS_TCP_MESSAGE: usize = 65_535;

/// Advertised EDNS0 UDP payload size (RFC 6891 / DNS Flag Day 2020).
pub const EDNS0_UDP_PAYLOAD_SIZE: u16 = 1232;

const MAX_DNS_NAME_LEN: usize = 255;
const MAX_LABEL_LEN: usize = 63;
const MAX_COMPRESSION_JUMPS: usize = 64;
const MAX_CNAME_DEPTH: usize = 16;
const MAX_ANSWER_RRS: usize = 256;
const MAX_EXTRACTED_ANSWERS: usize = 64;

const DNS_HEADER_LEN: usize = 12;
const DNS_CLASS_IN: u16 = 1;
const DNS_TYPE_CNAME: u16 = 5;
const DNS_TYPE_OPT: u16 = 41;

/// Supported DNS query record types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum RecordType {
    A = 1,
    Aaaa = 28,
}

/// DNS response status code (`RCODE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResponseCode {
    NoError,
    FormatError,
    ServerFailure,
    NxDomain,
    NotImplemented,
    Refused,
    Other(u8),
}

impl ResponseCode {
    /// Convert a 4-bit DNS header RCODE value.
    #[must_use]
    pub const fn from_u8(value: u8) -> Self {
        match value {
            0 => Self::NoError,
            1 => Self::FormatError,
            2 => Self::ServerFailure,
            3 => Self::NxDomain,
            4 => Self::NotImplemented,
            5 => Self::Refused,
            other => Self::Other(other),
        }
    }

    /// Return the numeric DNS RCODE value.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::NoError => 0,
            Self::FormatError => 1,
            Self::ServerFailure => 2,
            Self::NxDomain => 3,
            Self::NotImplemented => 4,
            Self::Refused => 5,
            Self::Other(other) => other,
        }
    }
}

/// Decoded DNS answer payload for one query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsResponse {
    pub id: u16,
    pub rcode: ResponseCode,
    pub truncated: bool,
    pub addresses: Vec<IpAddr>,
    pub min_ttl: Option<u32>,
}

/// Failure while encoding or decoding a DNS wire message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsWireError {
    InvalidName,
    Truncated,
    NotAResponse,
    IdMismatch,
    QuestionMismatch,
    InvalidLabel,
    CompressionLoop,
    CnameLoop,
    InvalidRecord,
}

impl fmt::Display for DnsWireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidName => "invalid DNS hostname",
            Self::Truncated => "truncated DNS message",
            Self::NotAResponse => "DNS message is not a response",
            Self::IdMismatch => "DNS response transaction ID mismatch",
            Self::QuestionMismatch => "DNS response question does not match query",
            Self::InvalidLabel => "invalid DNS wire label",
            Self::CompressionLoop => "DNS name compression loop",
            Self::CnameLoop => "DNS CNAME loop or excessive chain depth",
            Self::InvalidRecord => "malformed DNS resource record",
        };
        f.write_str(message)
    }
}

impl std::error::Error for DnsWireError {}

/// Validate and normalize an ASCII DNS hostname to lowercase without a trailing dot.
pub fn normalize_dns_name(host: &str) -> Result<String, DnsWireError> {
    let trimmed = host.strip_suffix('.').unwrap_or(host);
    if trimmed.is_empty() {
        return Err(DnsWireError::InvalidName);
    }
    // Each label contributes (1 + len) bytes, and the terminating root adds 1.
    if trimmed.len() + 2 > MAX_DNS_NAME_LEN {
        return Err(DnsWireError::InvalidName);
    }
    for label in trimmed.split('.') {
        if label.is_empty()
            || label.len() > MAX_LABEL_LEN
            || !label.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Err(DnsWireError::InvalidName);
        }
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Encode a single DNS query (`RD=1`, `EDNS0` UDP payload size `1232`) into `out`.
pub fn encode_query(
    id: u16,
    host: &str,
    qtype: RecordType,
    out: &mut Vec<u8>,
) -> Result<(), DnsWireError> {
    let normalized = normalize_dns_name(host)?;
    let estimated_len = DNS_HEADER_LEN + normalized.len() + 2 + 4 + 11;
    out.reserve(estimated_len);

    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100_u16.to_be_bytes()); // Standard query, RD=1.
    out.extend_from_slice(&1_u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&0_u16.to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0_u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&1_u16.to_be_bytes()); // ARCOUNT (EDNS0 OPT)

    for label in normalized.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0); // Root label.
    out.extend_from_slice(&(qtype as u16).to_be_bytes());
    out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());

    // EDNS0 OPT RR (RFC 6891).
    out.push(0);
    out.extend_from_slice(&DNS_TYPE_OPT.to_be_bytes());
    out.extend_from_slice(&EDNS0_UDP_PAYLOAD_SIZE.to_be_bytes());
    out.extend_from_slice(&0_u32.to_be_bytes());
    out.extend_from_slice(&0_u16.to_be_bytes());
    Ok(())
}

/// Decode and validate a DNS response against the expected ID, hostname, and record type.
pub fn decode_response(
    packet: &[u8],
    expected_id: u16,
    expected_host: &str,
    expected_qtype: RecordType,
) -> Result<DnsResponse, DnsWireError> {
    let expected_name = normalize_dns_name(expected_host)?;
    if packet.len() < DNS_HEADER_LEN {
        return Err(DnsWireError::Truncated);
    }

    let id = u16::from_be_bytes([packet[0], packet[1]]);
    if id != expected_id {
        return Err(DnsWireError::IdMismatch);
    }

    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if (flags & 0x8000) == 0 {
        return Err(DnsWireError::NotAResponse);
    }
    let truncated = (flags & 0x0200) != 0;
    let rcode = ResponseCode::from_u8((flags & 0x000F) as u8);

    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    let ancount = u16::from_be_bytes([packet[6], packet[7]]);

    let mut offset = DNS_HEADER_LEN;
    if qdcount > 1 {
        return Err(DnsWireError::QuestionMismatch);
    }
    if qdcount == 0 {
        if !truncated {
            return Err(DnsWireError::QuestionMismatch);
        }
        return Ok(DnsResponse {
            id,
            rcode,
            truncated: true,
            addresses: Vec::new(),
            min_ttl: None,
        });
    }

    // Validate the echoed question when present. A truncated UDP packet may end mid-question.
    match decode_question(packet, offset) {
        Ok((qname, qtype, qclass, next)) => {
            if qname != expected_name || qtype != (expected_qtype as u16) || qclass != DNS_CLASS_IN
            {
                return Err(DnsWireError::QuestionMismatch);
            }
            offset = next;
        }
        Err(DnsWireError::Truncated) if truncated => {
            return Ok(DnsResponse {
                id,
                rcode,
                truncated: true,
                addresses: Vec::new(),
                min_ttl: None,
            });
        }
        Err(error) => return Err(error),
    }

    if truncated {
        return Ok(DnsResponse {
            id,
            rcode,
            truncated: true,
            addresses: Vec::new(),
            min_ttl: None,
        });
    }

    if rcode != ResponseCode::NoError {
        return Ok(DnsResponse {
            id,
            rcode,
            truncated: false,
            addresses: Vec::new(),
            min_ttl: None,
        });
    }

    let mut cnames: Vec<(String, String, u32)> = Vec::new();
    let mut records: Vec<(String, IpAddr, u32)> = Vec::new();

    let answer_limit = usize::from(ancount).min(MAX_ANSWER_RRS);
    for _ in 0..answer_limit {
        let (owner, after_name) = decode_name(packet, offset)?;
        let header = packet
            .get(after_name..after_name + 10)
            .ok_or(DnsWireError::Truncated)?;
        let rtype = u16::from_be_bytes([header[0], header[1]]);
        let rclass = u16::from_be_bytes([header[2], header[3]]);
        let ttl = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
        let rdlen = usize::from(u16::from_be_bytes([header[8], header[9]]));

        let rdata_start = after_name + 10;
        let rdata_end = rdata_start
            .checked_add(rdlen)
            .ok_or(DnsWireError::InvalidRecord)?;
        let rdata = packet
            .get(rdata_start..rdata_end)
            .ok_or(DnsWireError::Truncated)?;

        if rclass == DNS_CLASS_IN {
            if rtype == DNS_TYPE_CNAME {
                let (target, next) = decode_name(packet, rdata_start)?;
                if next != rdata_end {
                    return Err(DnsWireError::InvalidRecord);
                }
                cnames.push((owner, target, ttl));
            } else if rtype == (expected_qtype as u16) {
                let ip = match expected_qtype {
                    RecordType::A => {
                        let octets: [u8; 4] =
                            rdata.try_into().map_err(|_| DnsWireError::InvalidRecord)?;
                        IpAddr::V4(Ipv4Addr::from(octets))
                    }
                    RecordType::Aaaa => {
                        let octets: [u8; 16] =
                            rdata.try_into().map_err(|_| DnsWireError::InvalidRecord)?;
                        IpAddr::V6(Ipv6Addr::from(octets))
                    }
                };
                records.push((owner, ip, ttl));
            }
        }

        offset = rdata_end;
    }

    let mut min_ttl: Option<u32> = None;
    let mut canonical = expected_name;
    let mut visited: Vec<String> = Vec::new();

    while let Some((_, target, ttl)) = cnames.iter().find(|(owner, _, _)| *owner == canonical) {
        if visited.len() >= MAX_CNAME_DEPTH
            || target == &canonical
            || visited.iter().any(|seen| seen == target)
        {
            return Err(DnsWireError::CnameLoop);
        }
        min_ttl = Some(min_ttl.map_or(*ttl, |existing| existing.min(*ttl)));
        visited.push(canonical);
        canonical = target.clone();
    }

    let mut addresses = Vec::new();
    for (owner, ip, ttl) in records {
        if owner == canonical {
            if addresses.len() >= MAX_EXTRACTED_ANSWERS {
                break;
            }
            min_ttl = Some(min_ttl.map_or(ttl, |existing| existing.min(ttl)));
            addresses.push(ip);
        }
    }

    Ok(DnsResponse {
        id,
        rcode,
        truncated: false,
        addresses,
        min_ttl,
    })
}

fn decode_question(packet: &[u8], start: usize) -> Result<(String, u16, u16, usize), DnsWireError> {
    let (name, after_name) = decode_name(packet, start)?;
    let tail = packet
        .get(after_name..after_name + 4)
        .ok_or(DnsWireError::Truncated)?;
    let qtype = u16::from_be_bytes([tail[0], tail[1]]);
    let qclass = u16::from_be_bytes([tail[2], tail[3]]);
    Ok((name, qtype, qclass, after_name + 4))
}

fn decode_name(packet: &[u8], start: usize) -> Result<(String, usize), DnsWireError> {
    let mut pos = start;
    let mut end_offset: Option<usize> = None;
    let mut jumps = 0usize;
    let mut wire_len = 0usize;
    let mut out = String::new();

    loop {
        let len_byte = *packet.get(pos).ok_or(DnsWireError::Truncated)?;
        match len_byte & 0xC0 {
            0x00 => {
                if len_byte == 0 {
                    wire_len = wire_len.checked_add(1).ok_or(DnsWireError::InvalidLabel)?;
                    if wire_len > MAX_DNS_NAME_LEN {
                        return Err(DnsWireError::InvalidLabel);
                    }
                    return Ok((out, end_offset.unwrap_or(pos + 1)));
                }

                let label_len = usize::from(len_byte);
                wire_len = wire_len
                    .checked_add(1 + label_len)
                    .ok_or(DnsWireError::InvalidLabel)?;
                // Reserve one byte for the root terminator.
                if wire_len >= MAX_DNS_NAME_LEN {
                    return Err(DnsWireError::InvalidLabel);
                }
                let label = packet
                    .get(pos + 1..pos + 1 + label_len)
                    .ok_or(DnsWireError::Truncated)?;
                if !label
                    .iter()
                    .all(|byte| byte.is_ascii_graphic() && *byte != b'.')
                {
                    return Err(DnsWireError::InvalidLabel);
                }
                if !out.is_empty() {
                    out.push('.');
                }
                for byte in label {
                    out.push(byte.to_ascii_lowercase() as char);
                }
                pos += 1 + label_len;
            }
            0xC0 => {
                let second = *packet.get(pos + 1).ok_or(DnsWireError::Truncated)?;
                let pointer = usize::from(u16::from_be_bytes([len_byte & 0x3F, second]));
                if end_offset.is_none() {
                    end_offset = Some(pos + 2);
                }
                jumps += 1;
                if jumps > MAX_COMPRESSION_JUMPS {
                    return Err(DnsWireError::CompressionLoop);
                }
                if pointer < DNS_HEADER_LEN || pointer >= packet.len() {
                    return Err(DnsWireError::InvalidLabel);
                }
                pos = pointer;
            }
            _ => return Err(DnsWireError::InvalidLabel),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_plain_name(name: &str, out: &mut Vec<u8>) {
        if !name.is_empty() {
            for label in name.split('.') {
                out.push(label.len() as u8);
                out.extend_from_slice(label.as_bytes());
            }
        }
        out.push(0);
    }

    fn build_response(
        id: u16,
        flags: u16,
        question: Option<(&str, RecordType, u16)>,
        answers: &[(&str, u16, u16, u32, &[u8])],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(&u16::from(question.is_some()).to_be_bytes());
        out.extend_from_slice(&(answers.len() as u16).to_be_bytes());
        out.extend_from_slice(&0_u16.to_be_bytes());
        out.extend_from_slice(&0_u16.to_be_bytes());

        if let Some((qname, qtype, qclass)) = question {
            encode_plain_name(qname, &mut out);
            out.extend_from_slice(&(qtype as u16).to_be_bytes());
            out.extend_from_slice(&qclass.to_be_bytes());
        }

        for (owner, rtype, rclass, ttl, rdata) in answers {
            encode_plain_name(owner, &mut out);
            out.extend_from_slice(&rtype.to_be_bytes());
            out.extend_from_slice(&rclass.to_be_bytes());
            out.extend_from_slice(&ttl.to_be_bytes());
            out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            out.extend_from_slice(rdata);
        }
        out
    }

    #[test]
    fn encodes_and_decodes_a_and_aaaa_queries() {
        let mut query_a = Vec::new();
        encode_query(0x1234, "Example.TEST.", RecordType::A, &mut query_a).unwrap();
        assert_eq!(&query_a[..4], &[0x12, 0x34, 0x01, 0x00]);
        assert_eq!(&query_a[4..12], &[0, 1, 0, 0, 0, 0, 0, 1]);

        let response_a = build_response(
            0x1234,
            0x8180,
            Some(("example.test", RecordType::A, DNS_CLASS_IN)),
            &[("EXAMPLE.TEST", 1, DNS_CLASS_IN, 60, &[192, 0, 2, 10])],
        );
        let decoded = decode_response(&response_a, 0x1234, "example.test", RecordType::A).unwrap();
        assert_eq!(decoded.rcode, ResponseCode::NoError);
        assert!(!decoded.truncated);
        assert_eq!(
            decoded.addresses,
            vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))]
        );
        assert_eq!(decoded.min_ttl, Some(60));

        let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let mut query_aaaa = Vec::new();
        encode_query(0, "v6.example.test", RecordType::Aaaa, &mut query_aaaa).unwrap();
        let response_aaaa = build_response(
            0,
            0x8180,
            Some(("v6.example.test", RecordType::Aaaa, DNS_CLASS_IN)),
            &[("v6.example.test", 28, DNS_CLASS_IN, 120, &v6.octets())],
        );
        let decoded =
            decode_response(&response_aaaa, 0, "v6.example.test", RecordType::Aaaa).unwrap();
        assert_eq!(decoded.addresses, vec![IpAddr::V6(v6)]);
        assert_eq!(decoded.min_ttl, Some(120));
    }

    #[test]
    fn follows_compressed_and_out_of_order_cname_chains() {
        let mut packet = Vec::new();
        packet.extend_from_slice(&0xABCD_u16.to_be_bytes());
        packet.extend_from_slice(&0x8180_u16.to_be_bytes());
        packet.extend_from_slice(&1_u16.to_be_bytes());
        packet.extend_from_slice(&3_u16.to_be_bytes());
        packet.extend_from_slice(&0_u16.to_be_bytes());
        packet.extend_from_slice(&0_u16.to_be_bytes());

        // Question at offset 12: alias.example.test
        let qname_offset = packet.len() as u16;
        encode_plain_name("alias.example.test", &mut packet);
        packet.extend_from_slice(&(RecordType::A as u16).to_be_bytes());
        packet.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());

        // Answer 1 (out of order): final.example.test -> 198.51.100.7
        let final_offset = packet.len() as u16;
        encode_plain_name("final.example.test", &mut packet);
        packet.extend_from_slice(&1_u16.to_be_bytes());
        packet.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        packet.extend_from_slice(&30_u32.to_be_bytes());
        packet.extend_from_slice(&4_u16.to_be_bytes());
        packet.extend_from_slice(&[198, 51, 100, 7]);

        // Answer 2: mid.example.test -> pointer to final.example.test
        let mid_offset = packet.len() as u16;
        encode_plain_name("mid.example.test", &mut packet);
        packet.extend_from_slice(&DNS_TYPE_CNAME.to_be_bytes());
        packet.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        packet.extend_from_slice(&45_u32.to_be_bytes());
        packet.extend_from_slice(&2_u16.to_be_bytes());
        packet.extend_from_slice(&(0xC000 | final_offset).to_be_bytes());

        // Answer 3: pointer to alias.example.test -> pointer to mid.example.test
        packet.extend_from_slice(&(0xC000 | qname_offset).to_be_bytes());
        packet.extend_from_slice(&DNS_TYPE_CNAME.to_be_bytes());
        packet.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        packet.extend_from_slice(&20_u32.to_be_bytes());
        packet.extend_from_slice(&2_u16.to_be_bytes());
        packet.extend_from_slice(&(0xC000 | mid_offset).to_be_bytes());

        let decoded =
            decode_response(&packet, 0xABCD, "alias.example.test", RecordType::A).unwrap();
        assert_eq!(
            decoded.addresses,
            vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))]
        );
        assert_eq!(decoded.min_ttl, Some(20));
    }

    #[test]
    fn rejects_compression_loops_and_cname_cycles() {
        // Compression pointer pointing to itself in answer owner.
        let mut loop_pkt = build_response(
            0x0042,
            0x8180,
            Some(("loop.test", RecordType::A, DNS_CLASS_IN)),
            &[],
        );
        // Set ANCOUNT = 1 and append self-referential pointer.
        loop_pkt[7] = 1;
        let ptr_pos = loop_pkt.len() as u16;
        loop_pkt.extend_from_slice(&(0xC000 | ptr_pos).to_be_bytes());
        loop_pkt.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 10, 0, 4, 1, 2, 3, 4]);
        assert_eq!(
            decode_response(&loop_pkt, 0x0042, "loop.test", RecordType::A),
            Err(DnsWireError::CompressionLoop)
        );

        let mut cname_a = Vec::new();
        encode_plain_name("b.test", &mut cname_a);
        let mut cname_b = Vec::new();
        encode_plain_name("a.test", &mut cname_b);
        let cycle_pkt = build_response(
            0x0043,
            0x8180,
            Some(("a.test", RecordType::A, DNS_CLASS_IN)),
            &[
                ("a.test", DNS_TYPE_CNAME, DNS_CLASS_IN, 10, &cname_a),
                ("b.test", DNS_TYPE_CNAME, DNS_CLASS_IN, 10, &cname_b),
            ],
        );
        assert_eq!(
            decode_response(&cycle_pkt, 0x0043, "a.test", RecordType::A),
            Err(DnsWireError::CnameLoop)
        );
    }

    #[test]
    fn handles_tc_bit_errors_and_validation_failures() {
        let tc = build_response(
            0x0001,
            0x8380,
            Some(("big.test", RecordType::A, DNS_CLASS_IN)),
            &[],
        );
        let decoded = decode_response(&tc, 0x0001, "big.test", RecordType::A).unwrap();
        assert!(decoded.truncated);
        assert!(decoded.addresses.is_empty());

        let nx = build_response(
            0x0002,
            0x8183,
            Some(("missing.test", RecordType::A, DNS_CLASS_IN)),
            &[],
        );
        let decoded = decode_response(&nx, 0x0002, "missing.test", RecordType::A).unwrap();
        assert_eq!(decoded.rcode, ResponseCode::NxDomain);
        assert!(decoded.addresses.is_empty());

        assert_eq!(
            decode_response(&nx, 0x9999, "missing.test", RecordType::A),
            Err(DnsWireError::IdMismatch)
        );
        assert_eq!(
            decode_response(&nx, 0x0002, "other.test", RecordType::A),
            Err(DnsWireError::QuestionMismatch)
        );

        let not_resp = build_response(
            0x0002,
            0x0100,
            Some(("missing.test", RecordType::A, DNS_CLASS_IN)),
            &[],
        );
        assert_eq!(
            decode_response(&not_resp, 0x0002, "missing.test", RecordType::A),
            Err(DnsWireError::NotAResponse)
        );

        assert_eq!(normalize_dns_name(""), Err(DnsWireError::InvalidName));
        assert_eq!(normalize_dns_name("."), Err(DnsWireError::InvalidName));
        assert_eq!(
            normalize_dns_name("bad..example"),
            Err(DnsWireError::InvalidName)
        );
        assert_eq!(
            normalize_dns_name(&"a".repeat(64)),
            Err(DnsWireError::InvalidName)
        );
    }
}
