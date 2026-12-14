//! ICMPv4 Fragmentation Needed and ICMPv6 Packet Too Big synthesis for
//! RFC 9484 CONNECT-IP MTU feedback.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::ip_packet;

/// Minimum IPv4 link MTU permitting every router to forward a packet (RFC 791 §3.2).
pub const IPV4_MIN_MTU: u16 = 68;
/// Maximum total length of an IPv4 packet carrying an ICMPv4 error (RFC 1812 §4.3.2.3).
pub const IPV4_ICMP_MAX_PACKET_LEN: usize = 576;
/// Minimum IPv6 link MTU (RFC 8200 §5, RFC 4443 §3.2).
pub const IPV6_MIN_MTU: u32 = 1280;
/// Maximum total length of an IPv6 Packet Too Big message (RFC 4443 §2.4(c)).
pub const IPV6_ICMP_MAX_PACKET_LEN: usize = 1280;

pub const ICMPV4_TYPE_DEST_UNREACHABLE: u8 = 3;
pub const ICMPV4_CODE_FRAG_NEEDED: u8 = 4;
pub const ICMPV6_TYPE_PACKET_TOO_BIG: u8 = 2;
pub const ICMPV6_CODE_PACKET_TOO_BIG: u8 = 0;
/// ICMPv6 Redirect message type (RFC 4861 §4.5, excluded from ICMP errors by RFC 4443 §2.4(e.2)).
pub const ICMPV6_TYPE_REDIRECT: u8 = 137;

/// Source addresses used for proxy-generated ICMP errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GatewayAddresses {
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
}

impl GatewayAddresses {
    /// Construct single-family source addresses for a TUN-bound reverse PTB.
    pub const fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => Self {
                ipv4: Some(v4),
                ipv6: None,
            },
            IpAddr::V6(v6) => Self {
                ipv4: None,
                ipv6: Some(v6),
            },
        }
    }
}

/// Select the outer source IP for a TUN-bound reverse ICMP Packet Too Big.
///
/// Linux drops ingress IPv4 packets on an interface when their source address is
/// local to that interface (`accept_local = 0` by default). For a validated TUN
/// return packet (`orig_src -> orig_dst`), `orig_dst` is the tunnel's leased
/// non-local client address routed back out through the TUN device, so using
/// `orig_dst` satisfies default `accept_local = 0` and strict `rp_filter = 1`
/// without host sysctl changes or `CAP_NET_RAW`.
pub fn reverse_ptb_source(packet: &[u8]) -> GatewayAddresses {
    let Ok(info) = ip_packet::parse(packet) else {
        return GatewayAddresses::default();
    };
    GatewayAddresses::from_ip(info.dst)
}

/// Reasons an oversized inner IP packet did not produce a Packet Too Big message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketTooBigSkip {
    NotOversized,
    MalformedPacket,
    MissingGateway,
    InvalidMtu,
    Ipv4DontFragmentClear,
    NonInitialFragment,
    IcmpErrorLoop,
    InvalidAddress,
    OutputBudgetTooSmall,
}

/// Validated synthesis parameters for an ICMPv4/ICMPv6 Packet Too Big response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketTooBigPlan(PacketTooBigPlanInner);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PacketTooBigPlanInner {
    V4 {
        gateway: Ipv4Addr,
        dst: Ipv4Addr,
        next_hop_mtu: u16,
        quote_len: usize,
        total_len: usize,
    },
    V6 {
        gateway: Ipv6Addr,
        dst: Ipv6Addr,
        next_hop_mtu: u32,
        quote_len: usize,
        total_len: usize,
    },
}

impl PacketTooBigPlan {
    /// Number of bytes from the triggering packet to quote inside the ICMP payload.
    pub const fn quote_len(self) -> usize {
        match self.0 {
            PacketTooBigPlanInner::V4 { quote_len, .. }
            | PacketTooBigPlanInner::V6 { quote_len, .. } => quote_len,
        }
    }

    /// Total length of the synthesized IP + ICMP error packet.
    pub const fn total_len(self) -> usize {
        match self.0 {
            PacketTooBigPlanInner::V4 { total_len, .. }
            | PacketTooBigPlanInner::V6 { total_len, .. } => total_len,
        }
    }

    /// Advertised Next-Hop MTU written into the ICMP header.
    pub const fn next_hop_mtu(self) -> u32 {
        match self.0 {
            PacketTooBigPlanInner::V4 { next_hop_mtu, .. } => next_hop_mtu as u32,
            PacketTooBigPlanInner::V6 { next_hop_mtu, .. } => next_hop_mtu,
        }
    }

    /// Outer IP source address selected for the ICMP error packet.
    pub const fn source(self) -> IpAddr {
        match self.0 {
            PacketTooBigPlanInner::V4 { gateway, .. } => IpAddr::V4(gateway),
            PacketTooBigPlanInner::V6 { gateway, .. } => IpAddr::V6(gateway),
        }
    }

    /// Outer IP destination address (the triggering packet's source IP).
    pub const fn destination(self) -> IpAddr {
        match self.0 {
            PacketTooBigPlanInner::V4 { dst, .. } => IpAddr::V4(dst),
            PacketTooBigPlanInner::V6 { dst, .. } => IpAddr::V6(dst),
        }
    }

    /// Whether this plan encodes an ICMPv4 Fragmentation Needed message.
    pub const fn is_ipv4(self) -> bool {
        matches!(self.0, PacketTooBigPlanInner::V4 { .. })
    }

    /// Whether this plan encodes an ICMPv6 Packet Too Big message.
    pub const fn is_ipv6(self) -> bool {
        matches!(self.0, PacketTooBigPlanInner::V6 { .. })
    }
}

/// Compute the RFC 1071 16-bit one's complement Internet checksum over a
/// sequence of byte chunks.
pub fn internet_checksum(chunks: &[&[u8]]) -> u16 {
    let mut sum: u64 = 0;
    let mut trailing: Option<u8> = None;

    for chunk in chunks {
        let mut slice = *chunk;
        if let Some(prev) = trailing
            && let Some((&first, rest)) = slice.split_first()
        {
            sum += u64::from(u16::from_be_bytes([prev, first]));
            slice = rest;
            trailing = None;
        }
        let mut octets8 = slice.chunks_exact(8);
        for block in &mut octets8 {
            sum += u64::from(u16::from_be_bytes([block[0], block[1]]))
                + u64::from(u16::from_be_bytes([block[2], block[3]]))
                + u64::from(u16::from_be_bytes([block[4], block[5]]))
                + u64::from(u16::from_be_bytes([block[6], block[7]]));
        }
        let mut pairs = octets8.remainder().chunks_exact(2);
        for pair in &mut pairs {
            sum += u64::from(u16::from_be_bytes([pair[0], pair[1]]));
        }
        if let Some(&rem) = pairs.remainder().first() {
            trailing = Some(rem);
        }
    }
    if let Some(rem) = trailing {
        sum += u64::from(u16::from_be_bytes([rem, 0]));
    }
    let mut folded: u32 = ((sum & 0xffff) as u32)
        + (((sum >> 16) & 0xffff) as u32)
        + (((sum >> 32) & 0xffff) as u32)
        + ((sum >> 48) as u32);
    folded = (folded & 0xffff) + (folded >> 16);
    folded = (folded & 0xffff) + (folded >> 16);
    !(folded as u16)
}

const fn is_valid_ipv4_gateway(addr: Ipv4Addr) -> bool {
    let octets = addr.octets();
    octets[0] != 0 && !addr.is_multicast() && octets[0] < 240
}

const fn is_valid_ipv4_source(addr: Ipv4Addr, gateway: Ipv4Addr) -> bool {
    let octets = addr.octets();
    let same = u32::from_be_bytes(octets) == u32::from_be_bytes(gateway.octets());
    octets[0] != 0 && !addr.is_multicast() && octets[0] < 240 && !same
}

const fn is_valid_ipv4_dest(addr: Ipv4Addr) -> bool {
    !addr.is_unspecified() && !addr.is_multicast() && !addr.is_broadcast()
}

const fn is_valid_ipv6_gateway(addr: Ipv6Addr) -> bool {
    !addr.is_unspecified() && !addr.is_multicast()
}

const fn is_valid_ipv6_source(addr: Ipv6Addr, gateway: Ipv6Addr) -> bool {
    let same = u128::from_be_bytes(addr.octets()) == u128::from_be_bytes(gateway.octets());
    !addr.is_unspecified() && !addr.is_multicast() && !same
}

const fn is_valid_ipv6_dest(addr: Ipv6Addr) -> bool {
    !addr.is_unspecified() && !addr.is_multicast()
}

/// Validate RFC 791 / RFC 1812 / RFC 4443 / RFC 9484 rules and plan an ICMP
/// Packet Too Big response from a packet prefix and wire length.
pub fn plan_packet_too_big(
    packet_prefix: &[u8],
    packet_len: usize,
    next_hop_mtu: usize,
    max_output_len: usize,
    gateways: GatewayAddresses,
) -> Result<PacketTooBigPlan, PacketTooBigSkip> {
    if packet_len <= next_hop_mtu {
        return Err(PacketTooBigSkip::NotOversized);
    }
    if packet_prefix.len() > packet_len {
        return Err(PacketTooBigSkip::MalformedPacket);
    }

    let version = *packet_prefix
        .first()
        .ok_or(PacketTooBigSkip::MalformedPacket)?
        >> 4;
    match version {
        4 => plan_v4_ptb(
            packet_prefix,
            packet_len,
            next_hop_mtu,
            max_output_len,
            gateways,
        ),
        6 => plan_v6_ptb(
            packet_prefix,
            packet_len,
            next_hop_mtu,
            max_output_len,
            gateways,
        ),
        _ => Err(PacketTooBigSkip::MalformedPacket),
    }
}

fn plan_v4_ptb(
    packet_prefix: &[u8],
    packet_len: usize,
    next_hop_mtu: usize,
    max_output_len: usize,
    gateways: GatewayAddresses,
) -> Result<PacketTooBigPlan, PacketTooBigSkip> {
    let info = ip_packet::parse(packet_prefix).map_err(|_| PacketTooBigSkip::MalformedPacket)?;
    if info.version != 4 {
        return Err(PacketTooBigSkip::MalformedPacket);
    }
    let header_len = usize::from(packet_prefix[0] & 0x0f) * 4;
    let ip_len = usize::from(info.total_len);
    if ip_len < header_len || ip_len > packet_len {
        return Err(PacketTooBigSkip::MalformedPacket);
    }
    if ip_len <= next_hop_mtu {
        return Err(PacketTooBigSkip::NotOversized);
    }

    let Some(gateway) = gateways.ipv4.filter(|&gw| is_valid_ipv4_gateway(gw)) else {
        return Err(PacketTooBigSkip::MissingGateway);
    };
    let Ok(mtu_u16) = u16::try_from(next_hop_mtu) else {
        return Err(PacketTooBigSkip::InvalidMtu);
    };
    if mtu_u16 < IPV4_MIN_MTU {
        return Err(PacketTooBigSkip::InvalidMtu);
    }

    let flags_frag = u16::from_be_bytes([packet_prefix[6], packet_prefix[7]]);
    if (flags_frag & 0x1fff) != 0 {
        return Err(PacketTooBigSkip::NonInitialFragment);
    }
    if (flags_frag & 0x4000) == 0 {
        return Err(PacketTooBigSkip::Ipv4DontFragmentClear);
    }

    if info.protocol == 1 {
        let Some(&icmp_type) = packet_prefix.get(header_len) else {
            return Err(PacketTooBigSkip::MalformedPacket);
        };
        if ip_len < header_len + 1 {
            return Err(PacketTooBigSkip::MalformedPacket);
        }
        // RFC 1812 §4.3.2.7: never send ICMP errors in response to ICMP errors.
        if matches!(icmp_type, 3 | 4 | 5 | 11 | 12) {
            return Err(PacketTooBigSkip::IcmpErrorLoop);
        }
    }

    let (IpAddr::V4(orig_src), IpAddr::V4(orig_dst)) = (info.src, info.dst) else {
        return Err(PacketTooBigSkip::MalformedPacket);
    };
    if !is_valid_ipv4_source(orig_src, gateway) || !is_valid_ipv4_dest(orig_dst) {
        return Err(PacketTooBigSkip::InvalidAddress);
    }

    let max_total = IPV4_ICMP_MAX_PACKET_LEN.min(max_output_len);
    let min_quote = (header_len + 8).min(ip_len);
    if max_total < 28 + min_quote {
        return Err(PacketTooBigSkip::OutputBudgetTooSmall);
    }
    let quote_len = ip_len.min(max_total - 28);
    Ok(PacketTooBigPlan(PacketTooBigPlanInner::V4 {
        gateway,
        dst: orig_src,
        next_hop_mtu: mtu_u16,
        quote_len,
        total_len: 28 + quote_len,
    }))
}

fn plan_v6_ptb(
    packet_prefix: &[u8],
    packet_len: usize,
    next_hop_mtu: usize,
    max_output_len: usize,
    gateways: GatewayAddresses,
) -> Result<PacketTooBigPlan, PacketTooBigSkip> {
    let info = ip_packet::parse(packet_prefix).map_err(|_| PacketTooBigSkip::MalformedPacket)?;
    if info.version != 6 {
        return Err(PacketTooBigSkip::MalformedPacket);
    }
    let (upper_proto, upper_offset) = ip_packet::resolve_v6_extensions(packet_prefix)
        .map_err(|_| PacketTooBigSkip::MalformedPacket)?;
    let payload_len = usize::from(u16::from_be_bytes([packet_prefix[4], packet_prefix[5]]));
    let ip_len = 40usize.saturating_add(payload_len);
    if ip_len > packet_len {
        return Err(PacketTooBigSkip::MalformedPacket);
    }
    if ip_len <= next_hop_mtu {
        return Err(PacketTooBigSkip::NotOversized);
    }

    let Some(gateway) = gateways.ipv6.filter(|&gw| is_valid_ipv6_gateway(gw)) else {
        return Err(PacketTooBigSkip::MissingGateway);
    };
    let Ok(mtu_u32) = u32::try_from(next_hop_mtu) else {
        return Err(PacketTooBigSkip::InvalidMtu);
    };
    if mtu_u32 < IPV6_MIN_MTU {
        return Err(PacketTooBigSkip::InvalidMtu);
    }

    let Some(upper) = upper_proto else {
        return Err(PacketTooBigSkip::NonInitialFragment);
    };
    if upper == 58 {
        if upper_offset >= ip_len {
            return Err(PacketTooBigSkip::MalformedPacket);
        }
        let Some(&icmp_type) = packet_prefix.get(upper_offset) else {
            return Err(PacketTooBigSkip::MalformedPacket);
        };
        // RFC 4443 §2.1 & §2.4(e.1)-(e.2): never send ICMPv6 errors in response
        // to ICMPv6 error messages (types 0..=127) or Redirect messages (type 137).
        if icmp_type < 128 || icmp_type == ICMPV6_TYPE_REDIRECT {
            return Err(PacketTooBigSkip::IcmpErrorLoop);
        }
    }

    let (IpAddr::V6(orig_src), IpAddr::V6(orig_dst)) = (info.src, info.dst) else {
        return Err(PacketTooBigSkip::MalformedPacket);
    };
    if !is_valid_ipv6_source(orig_src, gateway) || !is_valid_ipv6_dest(orig_dst) {
        return Err(PacketTooBigSkip::InvalidAddress);
    }

    let max_total = IPV6_ICMP_MAX_PACKET_LEN.min(max_output_len);
    let min_quote = upper_offset.max(40).min(ip_len);
    if max_total < 48 + min_quote {
        return Err(PacketTooBigSkip::OutputBudgetTooSmall);
    }
    let quote_len = ip_len.min(max_total - 48);
    Ok(PacketTooBigPlan(PacketTooBigPlanInner::V6 {
        gateway,
        dst: orig_src,
        next_hop_mtu: mtu_u32,
        quote_len,
        total_len: 48 + quote_len,
    }))
}

/// Encode a planned ICMP Packet Too Big packet into `out`, returning its length.
pub fn encode_packet_too_big(
    plan: PacketTooBigPlan,
    quoted: &[u8],
    out: &mut [u8],
) -> Result<usize, PacketTooBigSkip> {
    match plan.0 {
        PacketTooBigPlanInner::V4 {
            gateway,
            dst,
            next_hop_mtu,
            quote_len,
            total_len,
        } => {
            let Some(expected_total) = 28usize.checked_add(quote_len) else {
                return Err(PacketTooBigSkip::MalformedPacket);
            };
            if quote_len == 0
                || total_len != expected_total
                || total_len > IPV4_ICMP_MAX_PACKET_LEN
                || next_hop_mtu < IPV4_MIN_MTU
            {
                return Err(PacketTooBigSkip::MalformedPacket);
            }
            if quoted.len() < quote_len || out.len() < total_len {
                return Err(PacketTooBigSkip::OutputBudgetTooSmall);
            }
            out[28..total_len].copy_from_slice(&quoted[..quote_len]);
            out[..20].fill(0);
            out[0] = 0x45;
            out[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            out[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
            out[8] = 64;
            out[9] = 1;
            out[12..16].copy_from_slice(&gateway.octets());
            out[16..20].copy_from_slice(&dst.octets());
            let ip_csum = internet_checksum(&[&out[..20]]);
            out[10..12].copy_from_slice(&ip_csum.to_be_bytes());

            out[20] = ICMPV4_TYPE_DEST_UNREACHABLE;
            out[21] = ICMPV4_CODE_FRAG_NEEDED;
            out[22..26].fill(0);
            out[26..28].copy_from_slice(&next_hop_mtu.to_be_bytes());
            let icmp_csum = internet_checksum(&[&out[20..total_len]]);
            out[22..24].copy_from_slice(&icmp_csum.to_be_bytes());
            Ok(total_len)
        }
        PacketTooBigPlanInner::V6 {
            gateway,
            dst,
            next_hop_mtu,
            quote_len,
            total_len,
        } => {
            let Some(expected_total) = 48usize.checked_add(quote_len) else {
                return Err(PacketTooBigSkip::MalformedPacket);
            };
            if quote_len < 40
                || total_len != expected_total
                || total_len > IPV6_ICMP_MAX_PACKET_LEN
                || next_hop_mtu < IPV6_MIN_MTU
            {
                return Err(PacketTooBigSkip::MalformedPacket);
            }
            if quoted.len() < quote_len || out.len() < total_len {
                return Err(PacketTooBigSkip::OutputBudgetTooSmall);
            }
            let icmp_len = 8 + quote_len;
            out[48..total_len].copy_from_slice(&quoted[..quote_len]);
            out[0..4].copy_from_slice(&[0x60, 0, 0, 0]);
            out[4..6].copy_from_slice(&(icmp_len as u16).to_be_bytes());
            out[6] = 58;
            out[7] = 64;
            out[8..24].copy_from_slice(&gateway.octets());
            out[24..40].copy_from_slice(&dst.octets());

            out[40] = ICMPV6_TYPE_PACKET_TOO_BIG;
            out[41] = ICMPV6_CODE_PACKET_TOO_BIG;
            out[42..44].fill(0);
            out[44..48].copy_from_slice(&next_hop_mtu.to_be_bytes());

            let upper_len = (icmp_len as u32).to_be_bytes();
            let next_hdr = [0, 0, 0, 58];
            let icmp_csum =
                internet_checksum(&[&out[8..40], &upper_len, &next_hdr, &out[40..total_len]]);
            out[42..44].copy_from_slice(&icmp_csum.to_be_bytes());
            Ok(total_len)
        }
    }
}

/// Plan and encode an ICMP Packet Too Big packet into a caller-supplied buffer.
pub fn build_packet_too_big_into(
    packet: &[u8],
    next_hop_mtu: usize,
    max_output_len: usize,
    gateways: GatewayAddresses,
    out: &mut [u8],
) -> Result<usize, PacketTooBigSkip> {
    let plan = plan_packet_too_big(
        packet,
        packet.len(),
        next_hop_mtu,
        max_output_len.min(out.len()),
        gateways,
    )?;
    encode_packet_too_big(plan, packet, out)
}

/// Plan and allocate an ICMP Packet Too Big response for an oversized IP packet.
pub fn build_packet_too_big(
    packet: &[u8],
    next_hop_mtu: usize,
    max_output_len: usize,
    gateways: GatewayAddresses,
) -> Result<Vec<u8>, PacketTooBigSkip> {
    let plan = plan_packet_too_big(packet, packet.len(), next_hop_mtu, max_output_len, gateways)?;
    let mut out = vec![0u8; plan.total_len()];
    let written = encode_packet_too_big(plan, packet, &mut out)?;
    debug_assert_eq!(written, out.len());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_gateways() -> GatewayAddresses {
        GatewayAddresses {
            ipv4: Some(Ipv4Addr::new(10, 0, 0, 1)),
            ipv6: Some("fd00::1".parse().unwrap()),
        }
    }

    fn make_v4_packet(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        proto: u8,
        ihl_words: u8,
        flags_frag: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let header_len = usize::from(ihl_words) * 4;
        let total_len = header_len + payload.len();
        let mut pkt = vec![0u8; total_len];
        pkt[0] = (4 << 4) | (ihl_words & 0x0f);
        pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        pkt[6..8].copy_from_slice(&flags_frag.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = proto;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt[header_len..].copy_from_slice(payload);
        pkt
    }

    fn make_v6_packet(src: Ipv6Addr, dst: Ipv6Addr, next_header: u8, payload: &[u8]) -> Vec<u8> {
        let mut pkt = vec![0u8; 40 + payload.len()];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        pkt[6] = next_header;
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());
        pkt[40..].copy_from_slice(payload);
        pkt
    }

    #[test]
    fn internet_checksum_matches_across_arbitrary_splits() {
        let data =
            b"\x45\x00\x00\x3c\x1c\x46\x40\x00\x40\x06\x00\x00\xac\x10\x0a\x63\xac\x10\x0a\x0c\xab";
        let whole = internet_checksum(&[data]);
        let split = internet_checksum(&[&data[..3], &[], &data[3..10], &data[10..11], &data[11..]]);
        assert_eq!(whole, split);
        let mut verified = data.to_vec();
        verified[10..12].copy_from_slice(&whole.to_be_bytes());
        assert_eq!(internet_checksum(&[&verified]), 0);
    }

    #[test]
    fn builds_valid_ipv4_frag_needed_with_options_and_enforces_anti_loop() {
        let client = Ipv4Addr::new(10, 0, 0, 2);
        let target = Ipv4Addr::new(198, 51, 100, 10);
        let gateways = test_gateways();
        // IHL=6 (24-byte IPv4 header + 4-byte option) + 1296 payload = 1320 total
        let pkt = make_v4_packet(client, target, 17, 6, 0x4000, &vec![0xaa; 1296]);

        let ptb = build_packet_too_big(&pkt, 1280, 576, gateways).unwrap();
        assert_eq!(ptb.len(), IPV4_ICMP_MAX_PACKET_LEN);
        let outer = ip_packet::parse(&ptb).unwrap();
        assert_eq!(outer.version, 4);
        assert_eq!(outer.src, IpAddr::V4(gateways.ipv4.unwrap()));
        assert_eq!(outer.dst, IpAddr::V4(client));
        assert_eq!(outer.protocol, 1);
        assert_eq!(internet_checksum(&[&ptb[..20]]), 0);
        assert_eq!(internet_checksum(&[&ptb[20..]]), 0);
        assert_eq!(ptb[20], ICMPV4_TYPE_DEST_UNREACHABLE);
        assert_eq!(ptb[21], ICMPV4_CODE_FRAG_NEEDED);
        assert_eq!(u16::from_be_bytes([ptb[26], ptb[27]]), 1280);
        assert_eq!(&ptb[28..], &pkt[..548]);

        let embedded = ip_packet::parse_icmp_error_embedded(&ptb).unwrap();
        assert_eq!(embedded.info.src, IpAddr::V4(client));
        assert_eq!(embedded.info.dst, IpAddr::V4(target));
        assert_eq!(embedded.upper_protocol, Some(17));

        // Re-feeding a PTB packet must never trigger another PTB.
        assert_eq!(
            build_packet_too_big(&ptb, 68, 576, gateways),
            Err(PacketTooBigSkip::IcmpErrorLoop)
        );
    }

    #[test]
    fn ipv4_rejects_df_clear_fragments_error_types_bad_mtu_and_bad_addresses() {
        let client = Ipv4Addr::new(10, 0, 0, 2);
        let target = Ipv4Addr::new(198, 51, 100, 10);
        let gateways = test_gateways();

        assert_eq!(
            build_packet_too_big(
                &make_v4_packet(client, target, 17, 5, 0x0000, &[0; 1300]),
                1280,
                1280,
                gateways
            ),
            Err(PacketTooBigSkip::Ipv4DontFragmentClear)
        );
        assert_eq!(
            build_packet_too_big(
                &make_v4_packet(client, target, 17, 5, 0x4001, &[0; 1300]),
                1280,
                1280,
                gateways
            ),
            Err(PacketTooBigSkip::NonInitialFragment)
        );
        assert_eq!(
            build_packet_too_big(
                &make_v4_packet(client, target, 17, 5, 0x4000, &[0; 100]),
                67,
                576,
                gateways
            ),
            Err(PacketTooBigSkip::InvalidMtu)
        );
        // ICMPv4 Echo Request (type 8) DOES generate Frag Needed; type 11 does NOT.
        let mut echo = vec![0u8; 1300];
        echo[0] = 8;
        assert!(
            build_packet_too_big(
                &make_v4_packet(client, target, 1, 5, 0x4000, &echo),
                1280,
                576,
                gateways
            )
            .is_ok()
        );
        for err_type in [3u8, 4, 5, 11, 12] {
            let mut err_icmp = vec![0u8; 1300];
            err_icmp[0] = err_type;
            assert_eq!(
                build_packet_too_big(
                    &make_v4_packet(client, target, 1, 5, 0x4000, &err_icmp),
                    1280,
                    576,
                    gateways
                ),
                Err(PacketTooBigSkip::IcmpErrorLoop)
            );
        }
        assert_eq!(
            build_packet_too_big(
                &make_v4_packet(gateways.ipv4.unwrap(), target, 17, 5, 0x4000, &[0; 1300]),
                1280,
                576,
                gateways
            ),
            Err(PacketTooBigSkip::InvalidAddress)
        );
        assert_eq!(
            build_packet_too_big(
                &make_v4_packet(
                    client,
                    Ipv4Addr::new(224, 0, 0, 1),
                    17,
                    5,
                    0x4000,
                    &[0; 1300]
                ),
                1280,
                576,
                gateways
            ),
            Err(PacketTooBigSkip::InvalidAddress)
        );
    }

    #[test]
    fn builds_valid_ipv6_packet_too_big_and_enforces_rfc4443_rules() {
        let client: Ipv6Addr = "fd00::2".parse().unwrap();
        let target: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let gateways = test_gateways();
        let pkt = make_v6_packet(client, target, 17, &vec![0x55; 1310]);

        let ptb = build_packet_too_big(&pkt, 1280, 1280, gateways).unwrap();
        assert_eq!(ptb.len(), IPV6_ICMP_MAX_PACKET_LEN);
        assert_eq!(ptb[6], 58);
        assert_eq!(ptb[40], ICMPV6_TYPE_PACKET_TOO_BIG);
        assert_eq!(ptb[41], ICMPV6_CODE_PACKET_TOO_BIG);
        assert_eq!(
            u32::from_be_bytes([ptb[44], ptb[45], ptb[46], ptb[47]]),
            1280
        );
        assert_eq!(&ptb[48..], &pkt[..1232]);

        let upper_len = ((ptb.len() - 40) as u32).to_be_bytes();
        assert_eq!(
            internet_checksum(&[&ptb[8..40], &upper_len, &[0, 0, 0, 58], &ptb[40..]]),
            0
        );
        let embedded = ip_packet::parse_icmp_error_embedded(&ptb).unwrap();
        assert_eq!(embedded.info.src, IpAddr::V6(client));
        assert_eq!(embedded.info.dst, IpAddr::V6(target));

        // RFC 4443 forbids Next-Hop MTU < 1280 for IPv6.
        assert_eq!(
            build_packet_too_big(&pkt, 1279, 1280, gateways),
            Err(PacketTooBigSkip::InvalidMtu)
        );

        // Extension headers ending in ICMPv6 Echo Request (128) -> allowed; ICMPv6 Error (<128) -> blocked.
        let mut hbh_echo = vec![0u8; 1310];
        hbh_echo[0] = 58; // Hop-by-Hop -> ICMPv6
        hbh_echo[8] = 128; // Echo Request
        assert!(
            build_packet_too_big(
                &make_v6_packet(client, target, 0, &hbh_echo),
                1280,
                1280,
                gateways
            )
            .is_ok()
        );

        let mut hbh_err = hbh_echo.clone();
        hbh_err[8] = 2; // Packet Too Big
        assert_eq!(
            build_packet_too_big(
                &make_v6_packet(client, target, 0, &hbh_err),
                1280,
                1280,
                gateways
            ),
            Err(PacketTooBigSkip::IcmpErrorLoop)
        );

        // Non-initial IPv6 fragment -> skipped.
        let mut frag2 = vec![0u8; 1310];
        frag2[0] = 17;
        frag2[2..4].copy_from_slice(&0x0008u16.to_be_bytes());
        assert_eq!(
            build_packet_too_big(
                &make_v6_packet(client, target, 44, &frag2),
                1280,
                1280,
                gateways
            ),
            Err(PacketTooBigSkip::NonInitialFragment)
        );

        // Output budget smaller than 88 bytes -> OutputBudgetTooSmall.
        assert_eq!(
            build_packet_too_big(&pkt, 1280, 87, gateways),
            Err(PacketTooBigSkip::OutputBudgetTooSmall)
        );

        // RFC 4443 §2.4(e.2): ICMPv6 Redirect (type 137) must not generate PTB
        // whether directly under IPv6 or after extension headers, whereas
        // informational NDP types 135/136 still generate PTB.
        let mut redirect = vec![0u8; 1310];
        redirect[0] = ICMPV6_TYPE_REDIRECT;
        assert_eq!(
            build_packet_too_big(
                &make_v6_packet(client, target, 58, &redirect),
                1280,
                1280,
                gateways
            ),
            Err(PacketTooBigSkip::IcmpErrorLoop)
        );
        let mut hbh_dest_redirect = vec![0u8; 1310];
        hbh_dest_redirect[0] = 60; // Hop-by-Hop -> Destination Options
        hbh_dest_redirect[8] = 58; // Destination Options -> ICMPv6
        hbh_dest_redirect[16] = ICMPV6_TYPE_REDIRECT;
        assert_eq!(
            build_packet_too_big(
                &make_v6_packet(client, target, 0, &hbh_dest_redirect),
                1280,
                1280,
                gateways
            ),
            Err(PacketTooBigSkip::IcmpErrorLoop)
        );
        for allowed_type in [135u8, 136] {
            let mut ndp = vec![0u8; 1310];
            ndp[0] = 60;
            ndp[8] = 58;
            ndp[16] = allowed_type;
            assert!(
                build_packet_too_big(
                    &make_v6_packet(client, target, 0, &ndp),
                    1280,
                    1280,
                    gateways
                )
                .is_ok()
            );
        }
    }

    #[test]
    fn reverse_ptb_source_and_malformed_plan_encoding_are_safe() {
        let client4 = Ipv4Addr::new(10, 0, 0, 2);
        let remote4 = Ipv4Addr::new(198, 51, 100, 10);
        let v4 = make_v4_packet(remote4, client4, 17, 5, 0x4000, &[0; 1300]);
        assert_eq!(
            reverse_ptb_source(&v4),
            GatewayAddresses::from_ip(IpAddr::V4(client4))
        );

        let client6: Ipv6Addr = "fd00::2".parse().unwrap();
        let remote6: Ipv6Addr = "2001:db8::10".parse().unwrap();
        let v6 = make_v6_packet(remote6, client6, 17, &[0; 1300]);
        assert_eq!(
            reverse_ptb_source(&v6),
            GatewayAddresses::from_ip(IpAddr::V6(client6))
        );
        assert_eq!(reverse_ptb_source(&[0xff]), GatewayAddresses::default());

        let quoted = [0x45u8; 64];
        let mut out = [0u8; 128];
        for bad_v4 in [
            PacketTooBigPlan(PacketTooBigPlanInner::V4 {
                gateway: client4,
                dst: remote4,
                next_hop_mtu: 1280,
                quote_len: 0,
                total_len: 28,
            }),
            PacketTooBigPlan(PacketTooBigPlanInner::V4 {
                gateway: client4,
                dst: remote4,
                next_hop_mtu: 1280,
                quote_len: 20,
                total_len: 10,
            }),
            PacketTooBigPlan(PacketTooBigPlanInner::V4 {
                gateway: client4,
                dst: remote4,
                next_hop_mtu: 1280,
                quote_len: usize::MAX - 1,
                total_len: usize::MAX,
            }),
            PacketTooBigPlan(PacketTooBigPlanInner::V4 {
                gateway: client4,
                dst: remote4,
                next_hop_mtu: 67,
                quote_len: 28,
                total_len: 56,
            }),
            PacketTooBigPlan(PacketTooBigPlanInner::V4 {
                gateway: client4,
                dst: remote4,
                next_hop_mtu: 1280,
                quote_len: IPV4_ICMP_MAX_PACKET_LEN,
                total_len: 28 + IPV4_ICMP_MAX_PACKET_LEN,
            }),
            PacketTooBigPlan(PacketTooBigPlanInner::V6 {
                gateway: client6,
                dst: remote6,
                next_hop_mtu: 1280,
                quote_len: 39,
                total_len: 87,
            }),
            PacketTooBigPlan(PacketTooBigPlanInner::V6 {
                gateway: client6,
                dst: remote6,
                next_hop_mtu: 1279,
                quote_len: 40,
                total_len: 88,
            }),
            PacketTooBigPlan(PacketTooBigPlanInner::V6 {
                gateway: client6,
                dst: remote6,
                next_hop_mtu: 1280,
                quote_len: usize::MAX,
                total_len: usize::MAX,
            }),
        ] {
            assert_eq!(
                encode_packet_too_big(bad_v4, &quoted, &mut out),
                Err(PacketTooBigSkip::MalformedPacket)
            );
        }
    }
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(6)]
fn production_internet_checksum_chunk_invariance() {
    let bytes: [u8; 8] = kani::any();
    let len: usize = kani::any();
    let split1: usize = kani::any();
    let split2: usize = kani::any();
    kani::assume(len <= bytes.len());
    kani::assume(split1 <= split2 && split2 <= len);
    let data = &bytes[..len];
    let whole = internet_checksum(&[data]);
    let split = internet_checksum(&[&data[..split1], &data[split1..split2], &data[split2..]]);
    assert_eq!(whole, split);
    if len.is_multiple_of(2) {
        let check = whole.to_be_bytes();
        assert_eq!(internet_checksum(&[data, &check]), 0);
    }
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(9)]
fn production_icmp_ptb_plan_safety() {
    let prefix: [u8; 64] = kani::any();
    let prefix_len: usize = kani::any();
    let packet_len: usize = kani::any();
    let next_hop_mtu: usize = kani::any();
    let max_output_len: usize = kani::any();
    kani::assume(prefix_len <= prefix.len());
    let has_gw4: bool = kani::any();
    let has_gw6: bool = kani::any();
    let gw4 = has_gw4.then_some(Ipv4Addr::from(kani::any::<u32>()));
    let gw6 = has_gw6.then_some(Ipv6Addr::from(kani::any::<u128>()));
    let gateways = GatewayAddresses {
        ipv4: gw4,
        ipv6: gw6,
    };

    if let Ok(plan) = plan_packet_too_big(
        &prefix[..prefix_len],
        packet_len,
        next_hop_mtu,
        max_output_len,
        gateways,
    ) {
        assert!(packet_len > next_hop_mtu);
        assert!(plan.total_len() <= max_output_len);
        assert!(plan.quote_len() > 0);
        match plan.0 {
            PacketTooBigPlanInner::V4 {
                gateway,
                dst,
                next_hop_mtu: mtu,
                quote_len,
                total_len,
            } => {
                assert!(plan.is_ipv4() && !plan.is_ipv6());
                assert!(plan.next_hop_mtu() == u32::from(mtu));
                assert!(mtu >= IPV4_MIN_MTU);
                assert!(usize::from(mtu) == next_hop_mtu);
                assert!(total_len == 28 + quote_len);
                assert!(total_len <= IPV4_ICMP_MAX_PACKET_LEN);
                assert!(is_valid_ipv4_gateway(gateway));
                assert_ne!(u32::from(gateway), u32::from(dst));
            }
            PacketTooBigPlanInner::V6 {
                gateway,
                dst,
                next_hop_mtu: mtu,
                quote_len,
                total_len,
            } => {
                assert!(plan.is_ipv6() && !plan.is_ipv4());
                assert!(plan.next_hop_mtu() == mtu);
                assert!(mtu >= IPV6_MIN_MTU);
                assert!(mtu as usize == next_hop_mtu);
                assert!(total_len == 48 + quote_len);
                assert!(total_len <= IPV6_ICMP_MAX_PACKET_LEN);
                assert!(quote_len >= 40);
                assert!(is_valid_ipv6_gateway(gateway));
                assert_ne!(u128::from(gateway), u128::from(dst));
            }
        }
    }
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(9)]
fn production_icmp_ptb_encode_and_no_loop() {
    let version: u8 = if kani::any() { 4 } else { 6 };
    let packet_len: usize = kani::any();
    let next_hop_mtu: usize = kani::any();
    let payload: [u8; 8] = kani::any();
    kani::assume(packet_len >= 68 && packet_len <= 1600);
    kani::assume(next_hop_mtu <= 1600);
    let gateways = GatewayAddresses {
        ipv4: Some(Ipv4Addr::new(10, 0, 0, 1)),
        ipv6: Some(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
    };

    if version == 4 {
        let proto: u8 = if kani::any() {
            6
        } else if kani::any() {
            17
        } else {
            1
        };
        let src4: [u8; 4] = kani::any();
        let dst4: [u8; 4] = kani::any();
        let mut prefix = [0u8; 28];
        prefix[0] = 0x45;
        prefix[2..4].copy_from_slice(&(packet_len as u16).to_be_bytes());
        prefix[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        prefix[8] = 64;
        prefix[9] = proto;
        prefix[12..16].copy_from_slice(&src4);
        prefix[16..20].copy_from_slice(&dst4);
        prefix[20..28].copy_from_slice(&payload);

        if let Ok(plan) = plan_packet_too_big(&prefix, packet_len, next_hop_mtu, 56, gateways) {
            let PacketTooBigPlanInner::V4 {
                gateway,
                dst,
                next_hop_mtu: mtu,
                quote_len,
                total_len,
            } = plan.0
            else {
                panic!("expected IPv4 PTB plan");
            };
            assert_eq!(quote_len, 28);
            assert_eq!(total_len, 56);
            let plan = PacketTooBigPlan(PacketTooBigPlanInner::V4 {
                gateway,
                dst,
                next_hop_mtu: mtu,
                quote_len: 28,
                total_len: 56,
            });
            let mut out = [0u8; 56];
            let written = encode_packet_too_big(plan, &prefix, &mut out).unwrap();
            assert_eq!(written, 56);
            let parsed = ip_packet::parse(&out).unwrap();
            let embedded = ip_packet::parse_icmp_error_embedded(&out).unwrap();
            assert_eq!(parsed.version, 4);
            assert_eq!(parsed.protocol, 1);
            match (parsed.src, parsed.dst) {
                (IpAddr::V4(s), IpAddr::V4(d)) => {
                    assert_eq!(u32::from(s), u32::from(Ipv4Addr::new(10, 0, 0, 1)));
                    assert_eq!(u32::from(d), u32::from(Ipv4Addr::from(src4)));
                }
                _ => panic!("expected outer ipv4"),
            }
            assert_eq!(embedded.info.version, 4);
            match (embedded.info.src, embedded.info.dst) {
                (IpAddr::V4(s), IpAddr::V4(d)) => {
                    assert_eq!(u32::from(s), u32::from(Ipv4Addr::from(src4)));
                    assert_eq!(u32::from(d), u32::from(Ipv4Addr::from(dst4)));
                }
                _ => panic!("expected embedded ipv4"),
            }
            assert_eq!(out[20], ICMPV4_TYPE_DEST_UNREACHABLE);
            assert_eq!(out[21], ICMPV4_CODE_FRAG_NEEDED);
            assert_ne!(u16::from_be_bytes([out[6], out[7]]) & 0x4000, 0);
            assert_eq!(
                usize::from(u16::from_be_bytes([out[26], out[27]])),
                next_hop_mtu
            );
            let q_idx: usize = kani::any();
            kani::assume(q_idx < 28);
            assert_eq!(out[28 + q_idx], prefix[q_idx]);

            let mut ip_hdr_zeroed = [0u8; 20];
            ip_hdr_zeroed.copy_from_slice(&out[..20]);
            ip_hdr_zeroed[10..12].fill(0);
            assert_eq!(
                u16::from_be_bytes([out[10], out[11]]),
                internet_checksum(&[&ip_hdr_zeroed])
            );

            let mut icmp_zeroed = [0u8; 36];
            icmp_zeroed.copy_from_slice(&out[20..56]);
            icmp_zeroed[2..4].fill(0);
            assert_eq!(
                u16::from_be_bytes([out[22], out[23]]),
                internet_checksum(&[&icmp_zeroed])
            );

            assert!(plan_packet_too_big(&out, 56, next_hop_mtu, 56, gateways).is_err());
            let mut inflated = out;
            inflated[2..4].copy_from_slice(&128u16.to_be_bytes());
            assert_eq!(
                plan_packet_too_big(&inflated, 128, 68, 576, gateways),
                Err(PacketTooBigSkip::IcmpErrorLoop)
            );
        }
    } else {
        let proto: u8 = if kani::any() {
            6
        } else if kani::any() {
            17
        } else {
            58
        };
        let src6: [u8; 16] = kani::any();
        let dst6: [u8; 16] = kani::any();
        let mut prefix = [0u8; 48];
        prefix[0] = 0x60;
        prefix[4..6].copy_from_slice(&((packet_len - 40) as u16).to_be_bytes());
        prefix[6] = proto;
        prefix[7] = 64;
        prefix[8..24].copy_from_slice(&src6);
        prefix[24..40].copy_from_slice(&dst6);
        prefix[40..48].copy_from_slice(&payload);

        if let Ok(plan) = plan_packet_too_big(&prefix, packet_len, next_hop_mtu, 96, gateways) {
            let PacketTooBigPlanInner::V6 {
                gateway,
                dst,
                next_hop_mtu: mtu,
                quote_len,
                total_len,
            } = plan.0
            else {
                panic!("expected IPv6 PTB plan");
            };
            assert_eq!(quote_len, 48);
            assert_eq!(total_len, 96);
            let plan = PacketTooBigPlan(PacketTooBigPlanInner::V6 {
                gateway,
                dst,
                next_hop_mtu: mtu,
                quote_len: 48,
                total_len: 96,
            });
            let mut out = [0u8; 96];
            let written = encode_packet_too_big(plan, &prefix, &mut out).unwrap();
            assert_eq!(written, 96);
            let parsed = ip_packet::parse(&out).unwrap();
            let embedded = ip_packet::parse_icmp_error_embedded(&out).unwrap();
            assert_eq!(parsed.version, 6);
            assert_eq!(parsed.protocol, 58);
            match (parsed.src, parsed.dst) {
                (IpAddr::V6(s), IpAddr::V6(d)) => {
                    assert_eq!(
                        u128::from(s),
                        u128::from(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1))
                    );
                    assert_eq!(u128::from(d), u128::from(Ipv6Addr::from(src6)));
                }
                _ => panic!("expected outer ipv6"),
            }
            assert_eq!(embedded.info.version, 6);
            match (embedded.info.src, embedded.info.dst) {
                (IpAddr::V6(s), IpAddr::V6(d)) => {
                    assert_eq!(u128::from(s), u128::from(Ipv6Addr::from(src6)));
                    assert_eq!(u128::from(d), u128::from(Ipv6Addr::from(dst6)));
                }
                _ => panic!("expected embedded ipv6"),
            }
            assert_eq!(out[40], ICMPV6_TYPE_PACKET_TOO_BIG);
            assert_eq!(out[41], ICMPV6_CODE_PACKET_TOO_BIG);
            assert_eq!(
                u32::from_be_bytes([out[44], out[45], out[46], out[47]]) as usize,
                next_hop_mtu
            );
            let q_idx: usize = kani::any();
            kani::assume(q_idx < 48);
            assert_eq!(out[48 + q_idx], prefix[q_idx]);

            let mut icmp6_zeroed = [0u8; 56];
            icmp6_zeroed.copy_from_slice(&out[40..96]);
            icmp6_zeroed[2..4].fill(0);
            assert_eq!(
                u16::from_be_bytes([out[42], out[43]]),
                internet_checksum(&[
                    &out[8..40],
                    &56u32.to_be_bytes(),
                    &[0, 0, 0, 58],
                    &icmp6_zeroed,
                ])
            );

            assert!(plan_packet_too_big(&out, 96, next_hop_mtu, 96, gateways).is_err());
            let mut inflated = out;
            inflated[4..6].copy_from_slice(&1360u16.to_be_bytes());
            assert_eq!(
                plan_packet_too_big(&inflated, 1400, 1280, 1280, gateways),
                Err(PacketTooBigSkip::IcmpErrorLoop)
            );
        }
    }
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(6)]
fn production_icmp_v6_error_and_redirect_suppression() {
    let ext_case: u8 = kani::any();
    let icmp_type: u8 = kani::any();
    let mut prefix = [0u8; 64];
    prefix[0] = 0x60;
    prefix[4..6].copy_from_slice(&1300u16.to_be_bytes());
    prefix[7] = 64;
    prefix[8..24].copy_from_slice(&Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2).octets());
    prefix[24..40].copy_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets());

    let upper_offset = match ext_case % 4 {
        0 => {
            prefix[6] = 58;
            40
        }
        1 => {
            prefix[6] = 0;
            prefix[40] = 58;
            prefix[41] = 0;
            48
        }
        2 => {
            prefix[6] = 44;
            prefix[40] = 58;
            48
        }
        _ => {
            prefix[6] = 0;
            prefix[40] = 60;
            prefix[41] = 0;
            prefix[48] = 58;
            prefix[49] = 0;
            56
        }
    };
    prefix[upper_offset] = icmp_type;

    let gateways = GatewayAddresses {
        ipv4: None,
        ipv6: Some(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
    };
    let result = plan_packet_too_big(&prefix, 1340, 1280, 1280, gateways);
    if icmp_type < 128 || icmp_type == ICMPV6_TYPE_REDIRECT {
        assert_eq!(result, Err(PacketTooBigSkip::IcmpErrorLoop));
    } else {
        assert!(result.is_ok());
    }
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(10)]
fn production_icmp_ptb_encode_never_panics() {
    let is_v4: bool = kani::any();
    let next_hop_mtu_u16: u16 = kani::any();
    let next_hop_mtu_u32: u32 = kani::any();
    let quote_len: usize = kani::any();
    let total_len: usize = kani::any();
    let quoted_len: usize = kani::any();
    let out_len: usize = kani::any();
    kani::assume(quoted_len <= 48);
    kani::assume(out_len <= 96);

    let quoted: [u8; 48] = kani::any();
    let mut out: [u8; 96] = kani::any();

    let plan = if is_v4 {
        PacketTooBigPlan(PacketTooBigPlanInner::V4 {
            gateway: Ipv4Addr::from(kani::any::<u32>()),
            dst: Ipv4Addr::from(kani::any::<u32>()),
            next_hop_mtu: next_hop_mtu_u16,
            quote_len,
            total_len,
        })
    } else {
        PacketTooBigPlan(PacketTooBigPlanInner::V6 {
            gateway: Ipv6Addr::from(kani::any::<u128>()),
            dst: Ipv6Addr::from(kani::any::<u128>()),
            next_hop_mtu: next_hop_mtu_u32,
            quote_len,
            total_len,
        })
    };

    if let Ok(written) = encode_packet_too_big(plan, &quoted[..quoted_len], &mut out[..out_len]) {
        assert_eq!(written, plan.total_len());
        assert!(written <= out_len);
        assert!(plan.quote_len() <= quoted_len);
        if is_v4 {
            assert!(plan.next_hop_mtu() >= u32::from(IPV4_MIN_MTU));
            assert!(written <= IPV4_ICMP_MAX_PACKET_LEN);
        } else {
            assert!(plan.next_hop_mtu() >= IPV6_MIN_MTU);
            assert!(written <= IPV6_ICMP_MAX_PACKET_LEN);
        }
    }
}
