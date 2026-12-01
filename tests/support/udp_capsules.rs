//! Identical wire fixtures exercise CONNECT-UDP capsule handling on H2 and H3.

use masque::capsule::{CapsuleFrame, encoder};
use masque::varint;

pub fn ignored_capsules_then_datagram(payload: &[u8]) -> Vec<u8> {
    let mut wire = Vec::new();
    // Both large values exceed even the maximum UDP payload, not just a
    // configured small datagram limit. 0x21 and 0x40 are RFC 9297 GREASE types.
    // IP control types have no meaning on a CONNECT-UDP stream, even when
    // their values would be malformed for CONNECT-IP.
    for (kind, length) in [
        (0x20, 70_000),
        (0x21, 0),
        (0x40, 70_001),
        (1, 3),
        (2, 3),
        (3, 3),
        (varint::MAX_VALUE, 0),
    ] {
        encoder::encode(
            &CapsuleFrame::Unknown {
                capsule_type: kind,
                value: vec![0xff; length],
            },
            &mut wire,
        );
    }
    encoder::encode_datagram_context_zero(payload, &mut wire);
    wire
}

pub fn truncated_capsules() -> Vec<Vec<u8>> {
    let mut longest_type = Vec::new();
    varint::encode_to_vec(varint::MAX_VALUE, &mut longest_type).unwrap();
    let mut partial_length = longest_type.clone();
    partial_length.push(0xff);
    let mut huge_value = longest_type.clone();
    varint::encode_to_vec(varint::MAX_VALUE, &mut huge_value).unwrap();
    huge_value.push(0xaa);
    vec![
        vec![0xff],                // partial type
        longest_type,              // missing length
        partial_length,            // partial length
        huge_value,                // huge unknown value must still complete
        vec![0x40, 0x40, 2, 0xaa], // partial GREASE value
        vec![0, 2, 0],             // partial DATAGRAM value
    ]
}

/// Keep the bytewise header and vary DATA boundaries with a replayable seed.
pub fn fragments(wire: &[u8], mut seed: Option<u64>) -> impl Iterator<Item = &[u8]> {
    let (header, mut body) = wire.split_at(wire.len().min(16));
    header.chunks(1).chain(std::iter::from_fn(move || {
        if body.is_empty() {
            return None;
        }
        let width = seed.as_mut().map_or(997, |state| {
            // SplitMix64. A cap keeps every write within the small stream window.
            *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut word = *state;
            word = (word ^ (word >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            word = (word ^ (word >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            1 + ((word ^ (word >> 31)) % 2048) as usize
        });
        let (chunk, rest) = body.split_at(body.len().min(width));
        body = rest;
        Some(chunk)
    }))
}
