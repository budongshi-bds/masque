//! Wire fields of the server's process-local QUIC Retry tokens.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};

const TOKEN_VERSION: u8 = 1;
pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;
pub const MAX_CID_LEN: usize = 20;
// Bound the encoded version, timestamp, source IP, listener IP/port/scope,
// and length-prefixed original CID. Encrypt the fields without extra padding.
const MIN_BODY_LEN: usize = 1 + 8 + (1 + 4) + (1 + 4 + 2 + 4) + 1 + 1;
pub const MAX_BODY_LEN: usize = 1 + 8 + (1 + 16) + (1 + 16 + 2 + 4) + 1 + MAX_CID_LEN;
pub const MIN_TOKEN_LEN: usize = NONCE_LEN + MIN_BODY_LEN + TAG_LEN;
pub const MAX_TOKEN_LEN: usize = NONCE_LEN + MAX_BODY_LEN + TAG_LEN;

pub fn token_len_valid(len: usize) -> bool {
    (MIN_TOKEN_LEN..=MAX_TOKEN_LEN).contains(&len)
}

/// Split the AEAD inputs only after enforcing the allocation and work bound.
pub fn envelope(token: &[u8]) -> Option<(&[u8; NONCE_LEN], &[u8])> {
    if !token_len_valid(token.len()) {
        return None;
    }
    Some((token[..NONCE_LEN].try_into().ok()?, &token[NONCE_LEN..]))
}

pub fn append_body(
    body: &mut Vec<u8>,
    now: u64,
    source: SocketAddr,
    local: SocketAddr,
    cid: &[u8],
) -> Option<()> {
    if !(1..=MAX_CID_LEN).contains(&cid.len()) {
        return None;
    }
    body.push(TOKEN_VERSION);
    body.extend_from_slice(&now.to_be_bytes());
    encode_ip(source.ip().to_canonical(), body);
    encode_socket(canonical_socket(local), body);
    body.push(cid.len() as u8);
    body.extend_from_slice(cid);
    Some(())
}

/// Return the original CID from an already-authenticated plaintext.
pub fn validated_cid(
    body: &[u8],
    source: SocketAddr,
    local: SocketAddr,
    now: u64,
    ttl: u64,
) -> Option<&[u8]> {
    let mut cursor = 0usize;
    if *take(body, &mut cursor, 1)?.first()? != TOKEN_VERSION {
        return None;
    }
    let issued = u64::from_be_bytes(take(body, &mut cursor, 8)?.try_into().ok()?);
    if issued > now || now - issued > ttl {
        return None;
    }

    if decode_ip(body, &mut cursor)? != source.ip().to_canonical() {
        return None;
    }
    if decode_socket(body, &mut cursor)? != canonical_socket(local) {
        return None;
    }
    let odcid_len = *take(body, &mut cursor, 1)?.first()? as usize;
    if !(1..=MAX_CID_LEN).contains(&odcid_len) {
        return None;
    }
    let odcid = take(body, &mut cursor, odcid_len)?;
    if cursor != body.len() {
        return None;
    }
    Some(odcid)
}

fn take<'a>(bytes: &'a [u8], cursor: &mut usize, len: usize) -> Option<&'a [u8]> {
    let end = cursor.checked_add(len)?;
    let value = bytes.get(*cursor..end)?;
    *cursor = end;
    Some(value)
}

fn encode_ip(ip: IpAddr, out: &mut Vec<u8>) {
    match ip {
        IpAddr::V4(ip) => {
            out.push(4);
            out.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            out.push(6);
            out.extend_from_slice(&ip.octets());
        }
    }
}

fn decode_ip(bytes: &[u8], cursor: &mut usize) -> Option<IpAddr> {
    match *take(bytes, cursor, 1)?.first()? {
        4 => Some(IpAddr::V4(Ipv4Addr::from(
            <[u8; 4]>::try_from(take(bytes, cursor, 4)?).ok()?,
        ))),
        6 => Some(IpAddr::V6(Ipv6Addr::from(
            <[u8; 16]>::try_from(take(bytes, cursor, 16)?).ok()?,
        ))),
        _ => None,
    }
}

fn encode_socket(address: SocketAddr, out: &mut Vec<u8>) {
    encode_ip(address.ip(), out);
    out.extend_from_slice(&address.port().to_be_bytes());
    let scope_id = match address {
        SocketAddr::V4(_) => 0,
        SocketAddr::V6(address) => address.scope_id(),
    };
    out.extend_from_slice(&scope_id.to_be_bytes());
}

fn decode_socket(bytes: &[u8], cursor: &mut usize) -> Option<SocketAddr> {
    let ip = decode_ip(bytes, cursor)?;
    let port = u16::from_be_bytes(take(bytes, cursor, 2)?.try_into().ok()?);
    let scope_id = u32::from_be_bytes(take(bytes, cursor, 4)?.try_into().ok()?);
    match ip {
        IpAddr::V4(ip) if scope_id == 0 => Some(SocketAddr::new(IpAddr::V4(ip), port)),
        IpAddr::V4(_) => None,
        IpAddr::V6(ip) => Some(SocketAddr::V6(SocketAddrV6::new(ip, port, 0, scope_id))),
    }
}

fn canonical_socket(address: SocketAddr) -> SocketAddr {
    let mut canonical = SocketAddr::new(address.ip().to_canonical(), address.port());
    if let (SocketAddr::V6(orig), SocketAddr::V6(canon)) = (address, &mut canonical) {
        canon.set_scope_id(orig.scope_id());
    }
    canonical
}

#[cfg(kani)]
mod proofs {
    use super::*;

    fn address() -> SocketAddr {
        if kani::any() {
            SocketAddr::new(
                IpAddr::V4(Ipv4Addr::from(kani::any::<[u8; 4]>())),
                kani::any(),
            )
        } else {
            SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(kani::any::<[u8; 16]>()),
                kani::any(),
                0,
                kani::any(),
            ))
        }
    }

    #[kani::proof]
    fn production_retry_envelope() {
        let len: usize = kani::any();
        assert_eq!(token_len_valid(len), (55..=98).contains(&len));
        let bytes = [0u8; MAX_TOKEN_LEN + 1];
        let sample: usize = kani::any();
        kani::assume(sample <= bytes.len());
        assert_eq!(
            envelope(&bytes[..sample]).is_some(),
            token_len_valid(sample)
        );
    }

    #[kani::proof]
    #[kani::unwind(22)]
    fn production_retry_fields() {
        let bytes: [u8; MAX_BODY_LEN] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= MAX_BODY_LEN);
        let now: u64 = kani::any();
        let ttl: u64 = kani::any();
        let (source, local) = (address(), address());
        if let Some(cid) = validated_cid(&bytes[..len], source, local, now, ttl) {
            let mut other = local;
            other.set_port(local.port() ^ 1);
            assert!(validated_cid(&bytes[..len], source, other, now, ttl).is_none());
            let other_ip = match source.ip().to_canonical() {
                IpAddr::V4(ip) => IpAddr::V4(Ipv4Addr::from(u32::from(ip) ^ 1)),
                IpAddr::V6(ip) => IpAddr::V6(Ipv6Addr::from(u128::from(ip) ^ 1)),
            };
            assert!(
                validated_cid(
                    &bytes[..len],
                    SocketAddr::new(other_ip, source.port()),
                    local,
                    now,
                    ttl
                )
                .is_none()
            );
            assert!((1..=MAX_CID_LEN).contains(&cid.len()));
            assert_eq!(bytes[len - cid.len() - 1] as usize, cid.len());
            assert_eq!(bytes[0], TOKEN_VERSION);
            let issued = u64::from_be_bytes(bytes[1..9].try_into().unwrap());
            assert!(issued <= now && now - issued <= ttl);
        }
    }
    fn roundtrip<const N: usize>(source: SocketAddr, local: SocketAddr) {
        let cid: [u8; N] = kani::any();
        let mut body = Vec::with_capacity(MAX_BODY_LEN);
        append_body(&mut body, 7, source, local, &cid).unwrap();
        assert!(token_len_valid(body.len() + NONCE_LEN + TAG_LEN));
        assert_eq!(validated_cid(&body, source, local, 9, 2), Some(&cid[..]));
    }

    #[kani::proof]
    #[kani::unwind(22)]
    fn production_retry_roundtrip() {
        // Specialize the wire offsets per layout. The parser harness covers
        // arbitrary fields; the codec tests exercise all 80 family/length pairs.
        let v4 = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 123);
        let v6 = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 443, 0, 5));
        match kani::any::<u8>() {
            0 => roundtrip::<1>(v4, v4),
            1 => roundtrip::<8>(v4, v6),
            2 => roundtrip::<16>(v6, v4),
            _ => roundtrip::<MAX_CID_LEN>(v6, v6),
        }
    }
}
