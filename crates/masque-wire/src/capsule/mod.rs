// Capsule Protocol (RFC 9297) — types, encoder, and incremental decoder.
//
// Wire format:
//   Capsule {
//     Type   (varint),
//     Length (varint),
//     Value  (Length bytes),
//   }

pub mod datagram;
pub mod decoder;
pub mod encoder;
pub mod ip;
pub mod udp_bind;

use std::net::{Ipv4Addr, Ipv6Addr};

/// Capsule type IDs (RFC 9297, RFC 9484, CONNECT-UDP Bind).
pub const CAPSULE_DATAGRAM: u64 = 0x00;
pub const CAPSULE_ADDRESS_ASSIGN: u64 = 0x01;
pub const CAPSULE_ADDRESS_REQUEST: u64 = 0x02;
pub const CAPSULE_ROUTE_ADVERTISEMENT: u64 = 0x03;
pub const CAPSULE_COMPRESSION_ASSIGN: u64 = 0x11;
pub const CAPSULE_COMPRESSION_ACK: u64 = 0x12;
pub const CAPSULE_COMPRESSION_CLOSE: u64 = 0x13;

/// Target binding carried by a `COMPRESSION_ASSIGN` capsule (CONNECT-UDP Bind).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressionTarget {
    /// IP Version 0: uncompressed context carrying per-datagram `(IP, Port)`.
    Uncompressed,
    /// IP Version 4: compressed context mapped to an IPv4 `(addr, port)`.
    V4(Ipv4Addr, u16),
    /// IP Version 6: compressed context mapped to an IPv6 `(addr, port)`.
    V6(Ipv6Addr, u16),
}

/// Payload of a `COMPRESSION_ASSIGN` capsule (type `0x11`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompressionAssign {
    pub context_id: u64,
    pub target: CompressionTarget,
}

/// A decoded capsule frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapsuleFrame {
    /// DATAGRAM capsule (type 0x00) — raw payload for stream-based fallback.
    Datagram(Vec<u8>),

    /// ADDRESS_ASSIGN capsule (type 0x01).
    AddressAssign(Vec<AssignedAddress>),

    /// ADDRESS_REQUEST capsule (type 0x02).
    AddressRequest(Vec<RequestedAddress>),

    /// ROUTE_ADVERTISEMENT capsule (type 0x03).
    RouteAdvertisement(Vec<IpAddressRange>),

    /// COMPRESSION_ASSIGN capsule (type 0x11, CONNECT-UDP Bind).
    CompressionAssign(CompressionAssign),

    /// COMPRESSION_ACK capsule (type 0x12, CONNECT-UDP Bind).
    CompressionAck(u64),

    /// COMPRESSION_CLOSE capsule (type 0x13, CONNECT-UDP Bind).
    CompressionClose(u64),

    /// Unknown capsule type — must be silently ignored per spec.
    Unknown { capsule_type: u64, value: Vec<u8> },
}

/// An address in ADDRESS_ASSIGN / ADDRESS_REQUEST capsules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssignedAddress {
    pub request_id: u64,
    pub ip: IpAddress,
    pub prefix_len: u8,
}

/// Alias: ADDRESS_REQUEST uses the same wire format.
pub type RequestedAddress = AssignedAddress;

/// An IP address (v4 or v6) as it appears in capsule fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpAddress {
    V4(Ipv4Addr),
    V6(Ipv6Addr),
}

/// A route entry in ROUTE_ADVERTISEMENT capsules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpAddressRange {
    pub start: IpAddress,
    pub end: IpAddress,
    pub ip_protocol: u8,
}
