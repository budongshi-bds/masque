//! Bounded HTTP/3 target UDP responses without cross-thread slab contention.

use std::net::SocketAddr;

use bytes::{Bytes, BytesMut};

use crate::datagram::DatagramHeader;
use crate::net::target_udp::TargetRecvBatch;

pub(super) struct UdpResponse {
    pub(super) connection_index: u64,
    pub(super) stream_id: u64,
    pub(super) payload: std::io::Result<UdpResponsePayload>,
}

#[derive(Debug)]
pub(super) enum UdpResponsePayload {
    Connected(UdpDatagrams),
    Bound { peer: SocketAddr, payload: Bytes },
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum UdpDatagrams {
    Single(Bytes),
    Batch(Vec<Bytes>),
}

impl UdpDatagrams {
    #[inline]
    pub(super) fn single(bytes: Bytes) -> Self {
        Self::Single(bytes)
    }

    /// Encode all deliverable datagrams in `batch[..count]` using `header`.
    ///
    /// A single deliverable datagram avoids allocating the outer `Vec`.
    #[cfg(test)]
    #[inline]
    pub(super) fn from_batch(
        batch: &TargetRecvBatch,
        count: usize,
        header: &DatagramHeader,
    ) -> Option<Self> {
        let mut scratch = BytesMut::new();
        Self::from_batch_into(batch, count, header, &mut scratch)
    }

    /// Encode all deliverable datagrams in `batch[..count]` into a reusable
    /// slab so each batch avoids per-packet cross-thread heap allocations.
    #[inline]
    pub(super) fn from_batch_into(
        batch: &TargetRecvBatch,
        count: usize,
        header: &DatagramHeader,
        scratch: &mut BytesMut,
    ) -> Option<Self> {
        debug_assert!(scratch.is_empty());
        let total_bytes: usize = batch
            .datagrams(count)
            .map(|payload| header.len() + payload.len())
            .sum();
        if total_bytes == 0 {
            return None;
        }

        if scratch.capacity() < total_bytes {
            let min_slab = crate::net::target_udp::TARGET_BATCH_SIZE * 1_536;
            scratch.reserve(total_bytes.max(min_slab));
        }

        let mut iter = batch.datagrams(count);
        let first = header.encode_into_bytes(iter.next()?, scratch);
        let Some(second) = iter.next() else {
            return Some(Self::Single(first));
        };
        let mut packets = Vec::with_capacity(count.min(crate::net::target_udp::TARGET_BATCH_SIZE));
        packets.push(first);
        packets.push(header.encode_into_bytes(second, scratch));
        for payload in iter {
            packets.push(header.encode_into_bytes(payload, scratch));
        }
        Some(Self::Batch(packets))
    }

    #[inline]
    pub(super) fn len(&self) -> usize {
        match self {
            Self::Single(_) => 1,
            Self::Batch(packets) => packets.len(),
        }
    }

    #[inline]
    pub(super) fn into_packets(self) -> UdpDatagramsIter {
        match self {
            Self::Single(packet) => UdpDatagramsIter::Single(Some(packet)),
            Self::Batch(packets) => UdpDatagramsIter::Batch(packets.into_iter()),
        }
    }
}

pub(super) enum UdpDatagramsIter {
    Single(Option<Bytes>),
    Batch(std::vec::IntoIter<Bytes>),
}

impl Iterator for UdpDatagramsIter {
    type Item = Bytes;

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Single(packet) => packet.take(),
            Self::Batch(packets) => packets.next(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_or_oversized_batch_returns_none() {
        let mut batch = TargetRecvBatch::new(3);
        let header = DatagramHeader::new(4).unwrap();
        assert_eq!(UdpDatagrams::from_batch(&batch, 0, &header), None);

        batch.first_mut().copy_from_slice(b"abcd");
        batch.set_single(4);
        assert_eq!(UdpDatagrams::from_batch(&batch, 1, &header), None);
    }

    #[test]
    fn single_deliverable_datagram_uses_single_variant() {
        let mut batch = TargetRecvBatch::new(64);
        batch.first_mut()[..3].copy_from_slice(b"hey");
        batch.set_single(3);
        let header = DatagramHeader::new(12).unwrap();

        let datagrams = UdpDatagrams::from_batch(&batch, 1, &header).unwrap();
        assert_eq!(datagrams, UdpDatagrams::Single(header.encode_bytes(b"hey")));
        assert_eq!(datagrams.len(), 1);
        let packets: Vec<Bytes> = datagrams.into_packets().collect();
        assert_eq!(packets, vec![header.encode_bytes(b"hey")]);
    }

    #[test]
    fn multi_packet_batch_preserves_order() {
        let datagrams = UdpDatagrams::Batch(vec![
            Bytes::from_static(&[1, 2]),
            Bytes::from_static(&[3, 4, 5]),
        ]);
        assert_eq!(datagrams.len(), 2);
        let packets: Vec<Bytes> = datagrams.into_packets().collect();
        assert_eq!(
            packets,
            vec![Bytes::from_static(&[1, 2]), Bytes::from_static(&[3, 4, 5])]
        );
    }

    #[test]
    fn rolling_slab_reuses_buffer_across_batches() {
        let mut batch = TargetRecvBatch::new(64);
        let header = DatagramHeader::new(4).unwrap();
        let mut scratch =
            BytesMut::with_capacity(crate::net::target_udp::TARGET_BATCH_SIZE * 1_536);
        for payload in [
            b"".as_slice(),
            b"alpha".as_slice(),
            b"beta".as_slice(),
            b"gamma".as_slice(),
        ] {
            batch.first_mut()[..payload.len()].copy_from_slice(payload);
            batch.set_single(payload.len());
            let datagrams =
                UdpDatagrams::from_batch_into(&batch, 1, &header, &mut scratch).unwrap();
            assert_eq!(
                datagrams,
                UdpDatagrams::Single(header.encode_bytes(payload))
            );
            assert!(scratch.is_empty());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_recv_mmsg_batch_frames_all_deliverable_packets() {
        use std::net::UdpSocket;
        use std::os::fd::AsRawFd;

        let target = UdpSocket::bind("127.0.0.1:0").unwrap();
        let source = UdpSocket::bind("127.0.0.1:0").unwrap();
        source.connect(target.local_addr().unwrap()).unwrap();
        source.send(b"one").unwrap();
        source.send(b"toolong").unwrap();
        source.send(b"two").unwrap();

        let mut batch = TargetRecvBatch::new(3);
        let count = crate::net::target_udp::recv_mmsg(target.as_raw_fd(), &mut batch).unwrap();
        assert_eq!(count, 3);

        let header = DatagramHeader::new(4).unwrap();
        let datagrams = UdpDatagrams::from_batch(&batch, count, &header).unwrap();
        assert_eq!(datagrams.len(), 2);
        let packets: Vec<Bytes> = datagrams.into_packets().collect();
        assert_eq!(
            packets,
            vec![header.encode_bytes(b"one"), header.encode_bytes(b"two")]
        );
    }
}
