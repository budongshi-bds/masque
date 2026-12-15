//! Bounded CONNECT-UDP Bind capsule decoder preserving wire order across
//! `DATAGRAM`, `COMPRESSION_ASSIGN`, `COMPRESSION_ACK`, and `COMPRESSION_CLOSE`.

use super::datagram::DatagramCapsules;
use super::decoder::{DecodeError, parse_capsule_value};
use super::{CAPSULE_DATAGRAM, CapsuleFrame};

/// Maximum valid `COMPRESSION_ASSIGN` payload is 8-byte varint Context ID +
/// 1-byte IP Version + 16-byte IPv6 + 2-byte port = 27 bytes.
pub const MAX_UDP_BIND_CONTROL_SIZE: usize = 64;

/// Maximum active compression contexts allowed per bound UDP tunnel.
pub const MAX_UDP_BIND_CONTEXTS: usize = 256;

/// Ordered event yielded from a CONNECT-UDP Bind capsule stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UdpBindCapsuleEvent {
    Datagram(Vec<u8>),
    Control(CapsuleFrame),
}

/// Incremental decoder that accepts `DATAGRAM` and CONNECT-UDP Bind control
/// capsules while ignoring unknown capsules per RFC 9297 Section 3.2.
pub struct UdpBindCapsules {
    decoder: DatagramCapsules,
}

impl UdpBindCapsules {
    /// `max_datagram` limits the entire `DATAGRAM` capsule value, including its
    /// Context ID and optional uncompressed address header.
    pub fn new(max_datagram: usize) -> Self {
        Self {
            decoder: DatagramCapsules::with_udp_bind_controls(
                max_datagram,
                MAX_UDP_BIND_CONTROL_SIZE,
            ),
        }
    }

    pub fn is_partial(&self) -> bool {
        self.decoder.is_partial()
    }

    pub fn decode(&mut self, data: &[u8]) -> Result<Vec<UdpBindCapsuleEvent>, DecodeError> {
        let mut events = Vec::new();
        self.decoder.decode_slices_with(data, |kind, value| {
            events.push(if kind == CAPSULE_DATAGRAM {
                UdpBindCapsuleEvent::Datagram(value.to_vec())
            } else {
                UdpBindCapsuleEvent::Control(parse_capsule_value(kind, value)?)
            });
            Ok(())
        })?;
        Ok(events)
    }

    /// Decode `data` incrementally in wire order, borrowing complete `DATAGRAM`
    /// values when they arrive in a single slice while parsing known control capsules.
    pub fn decode_with(
        &mut self,
        data: &[u8],
        mut on_datagram: impl FnMut(&[u8]) -> Result<(), DecodeError>,
        mut on_control: impl FnMut(CapsuleFrame) -> Result<(), DecodeError>,
    ) -> Result<(), DecodeError> {
        self.decoder.decode_slices_with(data, |kind, value| {
            if kind == CAPSULE_DATAGRAM {
                on_datagram(value)
            } else {
                on_control(parse_capsule_value(kind, value)?)
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;
    use crate::capsule::{
        CAPSULE_ADDRESS_REQUEST, CAPSULE_COMPRESSION_ASSIGN, CAPSULE_DATAGRAM, CompressionAssign,
        CompressionTarget, encoder,
    };
    use crate::varint;

    #[test]
    fn bind_capsules_and_datagrams_preserve_order_across_all_splits() {
        let assign_v4 = CapsuleFrame::CompressionAssign(CompressionAssign {
            context_id: 2,
            target: CompressionTarget::V4(Ipv4Addr::new(192, 0, 2, 10), 5353),
        });
        let assign_v6 = CapsuleFrame::CompressionAssign(CompressionAssign {
            context_id: 4,
            target: CompressionTarget::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), 8443),
        });
        let ack = CapsuleFrame::CompressionAck(3);
        let close = CapsuleFrame::CompressionClose(2);

        let mut wire = vec![0x20, 3, 0xff, 0xff, 0xff];
        encoder::encode(&assign_v4, &mut wire);
        encoder::encode_datagram(&[2, b'h', b'i'], &mut wire);
        // Unknown and foreign CONNECT-IP capsules must be ignored on UDP Bind.
        wire.extend_from_slice(&[CAPSULE_ADDRESS_REQUEST as u8, 2, 1, 99]);
        encoder::encode(&assign_v6, &mut wire);
        encoder::encode(&ack, &mut wire);
        encoder::encode(&close, &mut wire);

        for split in 0..=wire.len() {
            let mut decoder = UdpBindCapsules::new(256);
            let mut events = decoder.decode(&wire[..split]).unwrap();
            events.extend(decoder.decode(&wire[split..]).unwrap());
            assert_eq!(
                events,
                [
                    UdpBindCapsuleEvent::Control(assign_v4.clone()),
                    UdpBindCapsuleEvent::Datagram(b"\x02hi".to_vec()),
                    UdpBindCapsuleEvent::Control(assign_v6.clone()),
                    UdpBindCapsuleEvent::Control(ack.clone()),
                    UdpBindCapsuleEvent::Control(close.clone()),
                ]
            );
            assert!(!decoder.is_partial());
        }
    }

    #[test]
    fn rejects_oversized_bind_control_and_zero_context_id() {
        let mut wire = vec![CAPSULE_COMPRESSION_ASSIGN as u8];
        varint::encode_to_vec(MAX_UDP_BIND_CONTROL_SIZE as u64 + 1, &mut wire).unwrap();
        assert!(matches!(
            UdpBindCapsules::new(128).decode(&wire),
            Err(DecodeError::TooLarge { .. })
        ));

        for raw in [
            vec![CAPSULE_COMPRESSION_ASSIGN as u8, 2, 0, 0],
            vec![CAPSULE_COMPRESSION_ASSIGN as u8, 1, 2],
            vec![CAPSULE_COMPRESSION_ASSIGN as u8, 3, 2, 0, 99],
            vec![CAPSULE_COMPRESSION_ASSIGN as u8, 5, 2, 4, 1, 2, 3],
            vec![CAPSULE_COMPRESSION_ASSIGN as u8, 2, 2, 5],
            vec![0x12, 1, 0],
            vec![0x12, 2, 2, 0],
            vec![0x13, 1, 0],
            vec![0x13, 2, 2, 0],
        ] {
            assert!(
                UdpBindCapsules::new(128).decode(&raw).is_err(),
                "expected error for {raw:?}"
            );
        }

        // Oversized datagram capsule is still enforced independently.
        let mut dgram = vec![CAPSULE_DATAGRAM as u8];
        varint::encode_to_vec(65, &mut dgram).unwrap();
        assert!(matches!(
            UdpBindCapsules::new(64).decode(&dgram),
            Err(DecodeError::TooLarge { .. })
        ));
    }
}
