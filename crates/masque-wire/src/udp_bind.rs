//! Wire codecs and RFC 9651 header helpers for `CONNECT-UDP Bind`
//! (`draft-ietf-masque-connect-udp-listen`).

use std::fmt::Write as _;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use bytes::BufMut;

use crate::varint;

/// Uncompressed datagram payload header length for IPv4:
/// `IP Version (1)` + `IPv4 (4)` + `UDP Port (2)`.
pub const UNCOMPRESSED_V4_HEADER_LEN: usize = 7;

/// Uncompressed datagram payload header length for IPv6:
/// `IP Version (1)` + `IPv6 (16)` + `UDP Port (2)`.
pub const UNCOMPRESSED_V6_HEADER_LEN: usize = 19;

/// Worst-case wire overhead before the UDP payload on a bound HTTP Datagram:
/// max 8-byte `Context ID` varint + 19-byte IPv6 uncompressed address tuple.
pub const MAX_BOUND_UDP_CONTEXT_HEADER_LEN: usize = 8 + UNCOMPRESSED_V6_HEADER_LEN;

/// Parsed value of an RFC 9651 Structured Field Boolean HTTP header field.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SfBooleanHeader {
    #[default]
    Absent,
    True,
    False,
    Invalid,
}

/// Decode an uncompressed bound HTTP Datagram payload following its `Context ID`:
/// `IP Version (8) || IP Address (32|128) || UDP Port (16) || UDP Payload (..)`.
pub fn decode_uncompressed_payload(data: &[u8]) -> Option<(SocketAddr, &[u8])> {
    let (&ip_version, rest) = data.split_first()?;
    match ip_version {
        4 => {
            if rest.len() < 6 {
                return None;
            }
            let ip = Ipv4Addr::new(rest[0], rest[1], rest[2], rest[3]);
            let port = u16::from_be_bytes([rest[4], rest[5]]);
            Some((SocketAddr::V4(SocketAddrV4::new(ip, port)), &rest[6..]))
        }
        6 => {
            if rest.len() < 18 {
                return None;
            }
            let octets: [u8; 16] = rest[..16].try_into().ok()?;
            let port = u16::from_be_bytes([rest[16], rest[17]]);
            Some((
                SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(octets), port, 0, 0)),
                &rest[18..],
            ))
        }
        _ => None,
    }
}

/// Exact byte length of `Context ID || [IP Version || IP || Port] || UDP Payload`.
pub fn encoded_bound_datagram_payload_len(
    context_id: u64,
    uncompressed_peer: Option<SocketAddr>,
    udp_payload_len: usize,
) -> Option<usize> {
    let context_len = varint::encoded_len(context_id).ok()?;
    let addr_len = match uncompressed_peer {
        None => 0,
        Some(SocketAddr::V4(_)) => UNCOMPRESSED_V4_HEADER_LEN,
        Some(SocketAddr::V6(_)) => UNCOMPRESSED_V6_HEADER_LEN,
    };
    context_len
        .checked_add(addr_len)?
        .checked_add(udp_payload_len)
}

/// Encode `Context ID || [IP Version || IP || Port] || UDP Payload` into `out`.
pub fn encode_bound_datagram_payload(
    context_id: u64,
    uncompressed_peer: Option<SocketAddr>,
    udp_payload: &[u8],
    out: &mut impl BufMut,
) -> Result<(), varint::Error> {
    varint::encode_to_buf(context_id, out)?;
    if let Some(peer) = uncompressed_peer {
        match peer {
            SocketAddr::V4(v4) => {
                out.put_u8(4);
                out.put_slice(&v4.ip().octets());
                out.put_u16(v4.port());
            }
            SocketAddr::V6(v6) => {
                out.put_u8(6);
                out.put_slice(&v6.ip().octets());
                out.put_u16(v6.port());
            }
        }
    }
    out.put_slice(udp_payload);
    Ok(())
}

pub(crate) fn parse_sf_boolean_prefix(trimmed: &[u8]) -> Option<(SfBooleanHeader, &[u8])> {
    match trimmed.get(..2) {
        Some(b"?1") => Some((SfBooleanHeader::True, &trimmed[2..])),
        Some(b"?0") => Some((SfBooleanHeader::False, &trimmed[2..])),
        _ => None,
    }
}

pub(crate) fn merge_sf_boolean_state(
    current: SfBooleanHeader,
    next: SfBooleanHeader,
) -> SfBooleanHeader {
    if current != SfBooleanHeader::Absent {
        SfBooleanHeader::Invalid
    } else {
        next
    }
}

/// Parse one RFC 9651 Structured Field Boolean Item (`?1` / `?0` with optional parameters).
pub fn parse_sf_boolean_value(value: &[u8]) -> SfBooleanHeader {
    let trimmed = trim_ows(value);
    let Some((result, mut rest)) = parse_sf_boolean_prefix(trimmed) else {
        return SfBooleanHeader::Invalid;
    };
    rest = trim_leading_ows(rest);
    if rest.is_empty() {
        return result;
    }
    while !rest.is_empty() {
        let Some(after_semi) = rest.strip_prefix(b";") else {
            return SfBooleanHeader::Invalid;
        };
        let after_ows = trim_leading_ows(after_semi);
        let Some(after_key) = consume_sf_key(after_ows) else {
            return SfBooleanHeader::Invalid;
        };
        rest = if let Some(after_eq) = after_key.strip_prefix(b"=") {
            let Some(after_val) = consume_sf_bare_item(after_eq) else {
                return SfBooleanHeader::Invalid;
            };
            trim_leading_ows(after_val)
        } else {
            trim_leading_ows(after_key)
        };
    }
    result
}

/// Combine multiple header occurrences for a single Structured Field Boolean item.
/// Duplicate header fields yield [`SfBooleanHeader::Invalid`].
pub fn merge_sf_boolean_header(current: SfBooleanHeader, next_value: &[u8]) -> SfBooleanHeader {
    merge_sf_boolean_state(current, parse_sf_boolean_value(next_value))
}

/// Parse zero or more HTTP field values for a Structured Field Boolean header.
pub fn parse_sf_boolean_headers<'a>(values: impl IntoIterator<Item = &'a [u8]>) -> SfBooleanHeader {
    let mut state = SfBooleanHeader::Absent;
    for value in values {
        state = merge_sf_boolean_header(state, value);
    }
    state
}

/// Format bound public socket addresses as an RFC 9651 List of Strings (`ip-port-tuple`).
pub fn format_proxy_public_address(addrs: &[SocketAddr]) -> String {
    let mut out = String::new();
    for (index, addr) in addrs.iter().enumerate() {
        if index > 0 {
            out.push_str(", ");
        }
        match addr {
            SocketAddr::V4(v4) => {
                let _ = write!(out, "\"{}:{}\"", v4.ip(), v4.port());
            }
            SocketAddr::V6(v6) => {
                let _ = write!(out, "\"[{}]:{}\"", v6.ip(), v6.port());
            }
        }
    }
    out
}

/// Parse an RFC 9651 `Proxy-Public-Address` List of Strings into `SocketAddr` tuples.
pub fn parse_proxy_public_address(value: &str) -> Option<Vec<SocketAddr>> {
    let mut rest = trim_ows(value.as_bytes());
    if rest.is_empty() {
        return None;
    }
    let mut out = Vec::new();
    loop {
        let after_quote = rest.strip_prefix(b"\"")?;
        let close = after_quote.iter().position(|b| *b == b'"')?;
        let item_bytes = &after_quote[..close];
        if item_bytes
            .iter()
            .any(|b| b.is_ascii_control() || *b == b'\\')
        {
            return None;
        }
        let item_str = std::str::from_utf8(item_bytes).ok()?;
        out.push(parse_ip_port_tuple(item_str)?);

        rest = trim_leading_ows(&after_quote[close + 1..]);
        while let Some(after_semi) = rest.strip_prefix(b";") {
            let after_ows = trim_leading_ows(after_semi);
            let after_key = consume_sf_key(after_ows)?;
            rest = if let Some(after_eq) = after_key.strip_prefix(b"=") {
                trim_leading_ows(consume_sf_bare_item(after_eq)?)
            } else {
                trim_leading_ows(after_key)
            };
        }
        if rest.is_empty() {
            return Some(out);
        }
        let after_comma = rest.strip_prefix(b",")?;
        rest = trim_leading_ows(after_comma);
        if rest.is_empty() {
            return None;
        }
    }
}

fn parse_ip_port_tuple(s: &str) -> Option<SocketAddr> {
    if let Some(after_bracket) = s.strip_prefix('[') {
        let (ip_str, port_str) = after_bracket.split_once("]:")?;
        if ip_str.contains('%') {
            return None;
        }
        let ip: Ipv6Addr = ip_str.parse().ok()?;
        let port = parse_nonzero_decimal_port(port_str)?;
        Some(SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0)))
    } else {
        let (ip_str, port_str) = s.split_once(':')?;
        let ip: Ipv4Addr = ip_str.parse().ok()?;
        let port = parse_nonzero_decimal_port(port_str)?;
        Some(SocketAddr::V4(SocketAddrV4::new(ip, port)))
    }
}

fn parse_nonzero_decimal_port(s: &str) -> Option<u16> {
    crate::uri::parse_nonzero_decimal_port_str(s)
}

fn trim_leading_ows(mut bytes: &[u8]) -> &[u8] {
    while let Some((&b, rest)) = bytes.split_first() {
        if b == b' ' || b == b'\t' {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

fn trim_ows(mut bytes: &[u8]) -> &[u8] {
    bytes = trim_leading_ows(bytes);
    while let Some((&b, rest)) = bytes.split_last() {
        if b == b' ' || b == b'\t' {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

fn is_sf_key_start(b: u8) -> bool {
    b.is_ascii_lowercase() || b == b'*'
}

fn is_sf_key_char(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.' | b'*')
}

fn consume_sf_key(bytes: &[u8]) -> Option<&[u8]> {
    let (&first, mut rest) = bytes.split_first()?;
    if !is_sf_key_start(first) {
        return None;
    }
    while let Some((&b, tail)) = rest.split_first() {
        if is_sf_key_char(b) {
            rest = tail;
        } else {
            break;
        }
    }
    Some(rest)
}

fn is_sf_token_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'*'
}

fn is_sf_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~:/".contains(&b)
}

fn consume_sf_bare_item(bytes: &[u8]) -> Option<&[u8]> {
    let &first = bytes.first()?;
    if first == b'"' {
        let mut i = 1;
        while i < bytes.len() {
            let b = bytes[i];
            if b == b'\\' {
                if i + 1 >= bytes.len() {
                    return None;
                }
                let escaped = bytes[i + 1];
                if escaped != b'\\' && escaped != b'"' {
                    return None;
                }
                i += 2;
            } else if b == b'"' {
                return Some(&bytes[i + 1..]);
            } else if !(0x20..=0x7e).contains(&b) {
                return None;
            } else {
                i += 1;
            }
        }
        return None;
    }
    if first == b'?' {
        return match bytes.get(1) {
            Some(b'0' | b'1') => Some(&bytes[2..]),
            _ => None,
        };
    }
    if first == b':' {
        let end = bytes[1..].iter().position(|b| *b == b':')?;
        let inner = &bytes[1..1 + end];
        if inner
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
        {
            return Some(&bytes[2 + end..]);
        }
        return None;
    }
    if is_sf_token_start(first) {
        let mut rest = &bytes[1..];
        while let Some((&b, tail)) = rest.split_first() {
            if is_sf_token_char(b) {
                rest = tail;
            } else {
                break;
            }
        }
        return Some(rest);
    }
    if first == b'-' || first.is_ascii_digit() {
        let mut i = usize::from(first == b'-');
        if !bytes.get(i).is_some_and(u8::is_ascii_digit) {
            return None;
        }
        let mut seen_dot = false;
        while i < bytes.len() {
            let b = bytes[i];
            if b.is_ascii_digit() {
                i += 1;
            } else if b == b'.' && !seen_dot && bytes.get(i + 1).is_some_and(u8::is_ascii_digit) {
                seen_dot = true;
                i += 1;
            } else {
                break;
            }
        }
        return Some(&bytes[i..]);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bound_datagram_roundtrip_and_short_inputs() {
        let v4: SocketAddr = "192.0.2.5:51820".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::9]:3478".parse().unwrap();

        for (cid, peer, payload) in [
            (2, Some(v4), b"hello-v4".as_slice()),
            (64, Some(v6), b"hello-v6".as_slice()),
            (4, None, b"compressed".as_slice()),
            (16_384, Some(v4), b"".as_slice()),
        ] {
            let mut buf = Vec::new();
            encode_bound_datagram_payload(cid, peer, payload, &mut buf).unwrap();
            assert_eq!(
                buf.len(),
                encoded_bound_datagram_payload_len(cid, peer, payload.len()).unwrap()
            );
            let (decoded_cid, cid_len) = varint::decode(&buf).unwrap();
            assert_eq!(decoded_cid, cid);
            let after = &buf[cid_len..];
            match peer {
                Some(expected) => {
                    let (decoded_peer, body) = decode_uncompressed_payload(after).unwrap();
                    assert_eq!(decoded_peer, expected);
                    assert_eq!(body, payload);
                }
                None => assert_eq!(after, payload),
            }
        }

        assert!(decode_uncompressed_payload(&[]).is_none());
        assert!(decode_uncompressed_payload(&[0]).is_none());
        assert!(decode_uncompressed_payload(&[5, 0, 0, 0, 0, 0, 0]).is_none());
        assert!(decode_uncompressed_payload(&[4, 1, 2, 3, 4, 5]).is_none());
        assert!(decode_uncompressed_payload(&[6; 18]).is_none());
    }

    #[test]
    fn sf_boolean_parser_accepts_params_and_rejects_duplicates_or_invalid() {
        assert_eq!(parse_sf_boolean_value(b"?1"), SfBooleanHeader::True);
        assert_eq!(parse_sf_boolean_value(b" ?0 "), SfBooleanHeader::False);
        assert_eq!(
            parse_sf_boolean_value(b"?1; foo=bar;baz=\"hi\""),
            SfBooleanHeader::True
        );
        for invalid in [
            b"".as_slice(),
            b"1",
            b"true",
            b"?2",
            b"?1,",
            b"?1;BadKey=1",
            b"?1;key=\"unterminated",
        ] {
            assert_eq!(
                parse_sf_boolean_value(invalid),
                SfBooleanHeader::Invalid,
                "expected invalid for {invalid:?}"
            );
        }
        assert_eq!(
            parse_sf_boolean_headers([b"?1".as_slice(), b"?1".as_slice()]),
            SfBooleanHeader::Invalid
        );
    }

    #[test]
    fn proxy_public_address_formats_and_parses() {
        let addrs: Vec<SocketAddr> = vec![
            "192.0.2.45:54321".parse().unwrap(),
            "[2001:db8::1234]:54321".parse().unwrap(),
        ];
        let header = format_proxy_public_address(&addrs);
        assert_eq!(header, "\"192.0.2.45:54321\", \"[2001:db8::1234]:54321\"");
        assert_eq!(parse_proxy_public_address(&header), Some(addrs));
        assert!(parse_proxy_public_address("").is_none());
        assert!(parse_proxy_public_address("\"192.0.2.45:54321\",").is_none());
        assert!(parse_proxy_public_address("\"192.0.2.45:0\"").is_none());
        assert!(parse_proxy_public_address("192.0.2.45:54321").is_none());
        assert!(parse_proxy_public_address("\"[fe80::1%eth0]:5000\"").is_none());
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;
    use crate::capsule::{
        CAPSULE_ADDRESS_ASSIGN, CAPSULE_ADDRESS_REQUEST, CAPSULE_COMPRESSION_ACK,
        CAPSULE_COMPRESSION_ASSIGN, CAPSULE_COMPRESSION_CLOSE, CAPSULE_DATAGRAM,
        CAPSULE_ROUTE_ADVERTISEMENT, CompressionAssign, CompressionTarget,
        datagram::DatagramCapsules,
        decoder::{decode_compression_assign_payload, decode_nonzero_context_id_payload},
        encoder,
        udp_bind::MAX_UDP_BIND_CONTROL_SIZE,
    };

    #[kani::proof]
    #[kani::unwind(6)]
    fn production_udp_bind_capsule_roundtrip_and_rejection() {
        // Capsule isolation gate: only DATAGRAM and 0x11/0x12/0x13 are accepted on UDP Bind.
        let payload_cap: usize = kani::any();
        let kind: u64 = kani::any();
        let gate = DatagramCapsules::with_udp_bind_controls(payload_cap, MAX_UDP_BIND_CONTROL_SIZE);
        let limit = gate.limit_for_kind(kind);
        match kind {
            CAPSULE_DATAGRAM => {
                assert_eq!(limit, Some(payload_cap));
            }
            CAPSULE_COMPRESSION_ASSIGN | CAPSULE_COMPRESSION_ACK | CAPSULE_COMPRESSION_CLOSE => {
                assert_eq!(limit, Some(MAX_UDP_BIND_CONTROL_SIZE));
            }
            CAPSULE_ADDRESS_ASSIGN | CAPSULE_ADDRESS_REQUEST | CAPSULE_ROUTE_ADVERTISEMENT => {
                assert!(limit.is_none());
            }
            _ => {
                assert!(limit.is_none());
            }
        }

        // Zero-heap TLV encode + header + payload decode roundtrip.
        let mode: u8 = kani::any();
        kani::assume(mode < 6);
        let context_id: u64 = kani::any();
        let mut wire = [0u8; 40];
        let mut cursor = &mut wire[..];
        match mode {
            0 => {
                kani::assume(context_id > 0 && context_id <= varint::MAX_VALUE);
                let assign = CompressionAssign {
                    context_id,
                    target: CompressionTarget::Uncompressed,
                };
                encoder::encode_compression_assign(&assign, &mut cursor);
                let written = 40 - cursor.len();
                let (c_type, tlen) = varint::decode(&wire[..written]).unwrap();
                let (c_len, llen) = varint::decode(&wire[tlen..written]).unwrap();
                assert_eq!(c_type, CAPSULE_COMPRESSION_ASSIGN);
                assert_eq!(tlen + llen + c_len as usize, written);
                let decoded =
                    decode_compression_assign_payload(&wire[tlen + llen..written]).unwrap();
                assert_eq!(decoded.context_id, context_id);
                assert!(matches!(decoded.target, CompressionTarget::Uncompressed));
            }
            1 => {
                kani::assume(context_id > 0 && context_id <= 16_383);
                let ip: [u8; 4] = kani::any();
                let port: u16 = kani::any();
                let assign = CompressionAssign {
                    context_id,
                    target: CompressionTarget::V4(Ipv4Addr::from(ip), port),
                };
                encoder::encode_compression_assign(&assign, &mut cursor);
                let written = 40 - cursor.len();
                let (c_type, tlen) = varint::decode(&wire[..written]).unwrap();
                let (c_len, llen) = varint::decode(&wire[tlen..written]).unwrap();
                assert_eq!(c_type, CAPSULE_COMPRESSION_ASSIGN);
                assert_eq!(tlen + llen + c_len as usize, written);
                let decoded =
                    decode_compression_assign_payload(&wire[tlen + llen..written]).unwrap();
                assert_eq!(decoded.context_id, context_id);
                if let CompressionTarget::V4(d_ip, d_port) = decoded.target {
                    assert_eq!(u32::from(d_ip), u32::from_be_bytes(ip));
                    assert_eq!(d_port, port);
                } else {
                    panic!("expected V4 target");
                }
            }
            2 => {
                kani::assume(context_id > 0 && context_id <= 16_383);
                let ip: [u8; 16] = kani::any();
                let port: u16 = kani::any();
                let assign = CompressionAssign {
                    context_id,
                    target: CompressionTarget::V6(Ipv6Addr::from(ip), port),
                };
                encoder::encode_compression_assign(&assign, &mut cursor);
                let written = 40 - cursor.len();
                let (c_type, tlen) = varint::decode(&wire[..written]).unwrap();
                let (c_len, llen) = varint::decode(&wire[tlen..written]).unwrap();
                assert_eq!(c_type, CAPSULE_COMPRESSION_ASSIGN);
                assert_eq!(tlen + llen + c_len as usize, written);
                let decoded =
                    decode_compression_assign_payload(&wire[tlen + llen..written]).unwrap();
                assert_eq!(decoded.context_id, context_id);
                if let CompressionTarget::V6(d_ip, d_port) = decoded.target {
                    assert_eq!(u128::from(d_ip), u128::from_be_bytes(ip));
                    assert_eq!(d_port, port);
                } else {
                    panic!("expected V6 target");
                }
            }
            3 => {
                kani::assume(context_id > 0 && context_id <= 16_383);
                encoder::encode_compression_ack(context_id, &mut cursor);
                let written = 40 - cursor.len();
                let (c_type, tlen) = varint::decode(&wire[..written]).unwrap();
                let (c_len, llen) = varint::decode(&wire[tlen..written]).unwrap();
                assert_eq!(c_type, CAPSULE_COMPRESSION_ACK);
                assert_eq!(tlen + llen + c_len as usize, written);
                assert_eq!(
                    decode_nonzero_context_id_payload(&wire[tlen + llen..written]),
                    Some(context_id)
                );
            }
            4 => {
                kani::assume(context_id > 0 && context_id <= 16_383);
                encoder::encode_compression_close(context_id, &mut cursor);
                let written = 40 - cursor.len();
                let (c_type, tlen) = varint::decode(&wire[..written]).unwrap();
                let (c_len, llen) = varint::decode(&wire[tlen..written]).unwrap();
                assert_eq!(c_type, CAPSULE_COMPRESSION_CLOSE);
                assert_eq!(tlen + llen + c_len as usize, written);
                assert_eq!(
                    decode_nonzero_context_id_payload(&wire[tlen + llen..written]),
                    Some(context_id)
                );
            }
            _ => {
                // Zero Context ID, invalid IP versions, and trailing bytes are rejected.
                assert!(decode_compression_assign_payload(&[0, 0]).is_err());
                assert!(decode_compression_assign_payload(&[2, 0, 99]).is_err());
                assert!(decode_compression_assign_payload(&[2, 5]).is_err());
                assert!(decode_nonzero_context_id_payload(&[0]).is_none());
                assert!(decode_nonzero_context_id_payload(&[2, 0]).is_none());
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn production_udp_bind_datagram_codec_safety() {
        let len: usize = kani::any();
        kani::assume(len <= 22);
        let raw: [u8; 22] = kani::any();
        let slice = &raw[..len];
        if let Some((peer, tail)) = decode_uncompressed_payload(slice) {
            match peer {
                SocketAddr::V4(_) => {
                    assert!(len >= UNCOMPRESSED_V4_HEADER_LEN);
                }
                SocketAddr::V6(_) => {
                    assert!(len >= UNCOMPRESSED_V6_HEADER_LEN);
                }
            }
            let context_id: u64 = kani::any();
            kani::assume(context_id > 0 && context_id <= 16_383);
            let mut out = [0u8; 32];
            let mut cursor = &mut out[..];
            encode_bound_datagram_payload(context_id, Some(peer), tail, &mut cursor).unwrap();
            let written = 32 - cursor.len();
            let expected_len =
                encoded_bound_datagram_payload_len(context_id, Some(peer), tail.len()).unwrap();
            assert_eq!(written, expected_len);
            let (decoded_cid, cid_len) = varint::decode(&out[..written]).unwrap();
            assert_eq!(decoded_cid, context_id);
            let (decoded_peer, decoded_tail) =
                decode_uncompressed_payload(&out[cid_len..written]).unwrap();
            assert_eq!(decoded_peer.port(), peer.port());
            match (decoded_peer, peer) {
                (SocketAddr::V4(a), SocketAddr::V4(b)) => {
                    assert_eq!(u32::from(*a.ip()), u32::from(*b.ip()));
                }
                (SocketAddr::V6(a), SocketAddr::V6(b)) => {
                    assert_eq!(u128::from(*a.ip()), u128::from(*b.ip()));
                }
                _ => panic!("mismatched peer family"),
            }
            assert_eq!(decoded_tail.len(), tail.len());
        }
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn production_udp_bind_header_and_uri_validation() {
        // Exhaustively check 0..=2 byte SF boolean prefix parsing and duplicate merging.
        let len: usize = kani::any();
        kani::assume(len <= 2);
        let bytes: [u8; 2] = kani::any();
        let slice = &bytes[..len];
        let prefix = parse_sf_boolean_prefix(slice);
        if len == 2 && bytes[0] == b'?' && (bytes[1] == b'1' || bytes[1] == b'0') {
            let (state, tail) = prefix.unwrap();
            assert!(tail.is_empty());
            let expected = if bytes[1] == b'1' {
                SfBooleanHeader::True
            } else {
                SfBooleanHeader::False
            };
            assert_eq!(state, expected);
            assert_eq!(
                merge_sf_boolean_state(SfBooleanHeader::Absent, state),
                expected
            );
            assert_eq!(
                merge_sf_boolean_state(SfBooleanHeader::True, state),
                SfBooleanHeader::Invalid
            );
        } else {
            assert!(prefix.is_none());
            assert_eq!(
                merge_sf_boolean_state(SfBooleanHeader::True, SfBooleanHeader::Invalid),
                SfBooleanHeader::Invalid
            );
        }

        // Zero-heap URI segment classification across wildcard, partial wildcard, port 0, concrete.
        let is_wildcard_host: bool = kani::any();
        let is_wildcard_port: bool = kani::any();
        let host_seg = if is_wildcard_host { "*" } else { "h" };
        let port_seg = if is_wildcard_port { "*" } else { "9" };
        let seg_res = crate::uri::classify_udp_target_segments(host_seg, port_seg);
        match (is_wildcard_host, is_wildcard_port) {
            (true, true) => {
                assert_eq!(seg_res, crate::uri::UdpSegmentClassification::Wildcard);
            }
            (false, false) => {
                assert_eq!(seg_res, crate::uri::UdpSegmentClassification::Concrete(9));
            }
            _ => {
                assert_eq!(seg_res, crate::uri::UdpSegmentClassification::InvalidTarget);
            }
        }
        assert_eq!(
            crate::uri::classify_udp_target_segments("", "9"),
            crate::uri::UdpSegmentClassification::EmptyHost
        );
        assert_eq!(
            crate::uri::classify_udp_target_segments("h", "0"),
            crate::uri::UdpSegmentClassification::InvalidPort
        );

        // Symbolic decimal port validation (0..=5 bytes) never accepts empty, non-digits, or 0.
        let plen: usize = kani::any();
        kani::assume(plen <= 5);
        let pbytes: [u8; 5] = kani::any();
        if let Some(port) = crate::uri::parse_nonzero_decimal_port_bytes(&pbytes[..plen]) {
            assert!(port != 0);
            assert!(plen > 0);
            assert!(pbytes[..plen].iter().all(u8::is_ascii_digit));
        }
    }
}
