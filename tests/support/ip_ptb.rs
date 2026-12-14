use std::io::Read as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
use std::time::{Duration, Instant};

use masque::capsule::{CapsuleFrame, IpAddress};
use masque::config::ServerConfig;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};

pub const TARGET_V4: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
pub const TARGET_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1);

pub fn configure(config: &mut ServerConfig, tun_name: &str, tun_mtu: usize) {
    assert_eq!(
        std::env::var("MASQUE_TEST_NETNS").as_deref(),
        Ok("1"),
        "run through tests/connect-ip-ptb.sh in an isolated network namespace"
    );
    config.ip_proxy.enabled = true;
    config.ip_proxy.require_tun = true;
    config.ip_proxy.tun_name = tun_name.to_string();
    config.ip_proxy.tun_mtu = tun_mtu;
    config.ip_proxy.tun_offload = std::env::var("MASQUE_IP_TEST_TUN_OFFLOAD").as_deref() == Ok("1");
}

pub fn assert_default_accept_local_zero(tun_name: &str) {
    for path in [
        "/proc/sys/net/ipv4/conf/all/accept_local".to_string(),
        format!("/proc/sys/net/ipv4/conf/{tun_name}/accept_local"),
    ] {
        let value =
            std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("failed to read {path}: {e}"));
        assert_eq!(
            value.trim(),
            "0",
            "expected Linux default accept_local=0 at {path}"
        );
    }
}

pub fn assigned_pair(frames: &[CapsuleFrame]) -> (Ipv4Addr, Ipv6Addr) {
    let mut v4 = None;
    let mut v6 = None;
    for frame in frames {
        if let CapsuleFrame::AddressAssign(entries) = frame {
            for entry in entries {
                match entry.ip {
                    IpAddress::V4(ip) => v4 = Some(ip),
                    IpAddress::V6(ip) => v6 = Some(ip),
                }
            }
        }
    }
    (
        v4.expect("CONNECT-IP must assign an IPv4 address"),
        v6.expect("CONNECT-IP must assign an IPv6 address"),
    )
}

pub fn verify_reverse_ptb_delivery(
    client_v4: Ipv4Addr,
    client_v6: Ipv6Addr,
    expected_mtu_min: usize,
    expected_mtu_max: usize,
    mut pump: impl FnMut(),
) {
    let raw4 = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4)).unwrap();
    raw4.set_nonblocking(true).unwrap();
    raw4.bind(&SockAddr::from(SocketAddrV4::new(TARGET_V4, 0)))
        .unwrap();

    let raw6 = Socket::new(Domain::IPV6, Type::RAW, Some(Protocol::ICMPV6)).unwrap();
    raw6.set_nonblocking(true).unwrap();
    raw6.bind(&SockAddr::from(SocketAddrV6::new(TARGET_V6, 0, 0, 0)))
        .unwrap();

    let sender4 = UdpSocket::bind(SocketAddr::new(IpAddr::V4(TARGET_V4), 0)).unwrap();
    sender4
        .connect(SocketAddr::new(IpAddr::V4(client_v4), 49152))
        .unwrap();

    let sender6 = UdpSocket::bind(SocketAddr::new(IpAddr::V6(TARGET_V6), 0)).unwrap();
    sender6
        .connect(SocketAddr::new(IpAddr::V6(client_v6), 49152))
        .unwrap();

    let payload = [0x5au8; 1400];
    sender4.send(&payload).unwrap();
    sender6.send(&payload).unwrap();

    let mut raw4_ref: &Socket = &raw4;
    let mut raw6_ref: &Socket = &raw6;
    let mut buf = [0u8; 2048];
    let mut got_v4 = false;
    let mut got_v6 = false;
    let deadline = Instant::now() + Duration::from_secs(4);

    while Instant::now() < deadline && !(got_v4 && got_v6) {
        pump();
        if !got_v4 {
            loop {
                match raw4_ref.read(&mut buf) {
                    Ok(n) => {
                        let pkt = &buf[..n];
                        if pkt.len() >= 28
                            && (pkt[0] >> 4) == 4
                            && pkt[9] == 1
                            && pkt[12..16] == client_v4.octets()
                            && pkt[16..20] == TARGET_V4.octets()
                            && pkt[20] == masque::icmp::ICMPV4_TYPE_DEST_UNREACHABLE
                            && pkt[21] == masque::icmp::ICMPV4_CODE_FRAG_NEEDED
                        {
                            let mtu = usize::from(u16::from_be_bytes([pkt[26], pkt[27]]));
                            assert!(
                                (expected_mtu_min..=expected_mtu_max).contains(&mtu),
                                "unexpected reverse ICMPv4 MTU {mtu} (expected {expected_mtu_min}..={expected_mtu_max})"
                            );
                            let embedded = masque::ip_packet::parse_icmp_error_embedded(pkt)
                                .expect("valid embedded IPv4 header");
                            assert_eq!(embedded.info.src, IpAddr::V4(TARGET_V4));
                            assert_eq!(embedded.info.dst, IpAddr::V4(client_v4));
                            got_v4 = true;
                            break;
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(err) => panic!("raw ICMPv4 read failed: {err}"),
                }
            }
        }
        if !got_v6 {
            loop {
                match raw6_ref.read(&mut buf) {
                    Ok(n) => {
                        let icmp = &buf[..n];
                        if icmp.len() >= 48
                            && icmp[0] == masque::icmp::ICMPV6_TYPE_PACKET_TOO_BIG
                            && icmp[1] == masque::icmp::ICMPV6_CODE_PACKET_TOO_BIG
                            && icmp[8 + 8..8 + 24] == TARGET_V6.octets()
                            && icmp[8 + 24..8 + 40] == client_v6.octets()
                        {
                            let mtu =
                                u32::from_be_bytes([icmp[4], icmp[5], icmp[6], icmp[7]]) as usize;
                            assert!(
                                (expected_mtu_min..=expected_mtu_max).contains(&mtu),
                                "unexpected reverse ICMPv6 MTU {mtu} (expected {expected_mtu_min}..={expected_mtu_max})"
                            );
                            got_v6 = true;
                            break;
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(err) => panic!("raw ICMPv6 read failed: {err}"),
                }
            }
        }
        if !(got_v4 && got_v6) {
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    assert!(
        got_v4,
        "reverse ICMPv4 Frag Needed was not delivered with accept_local=0"
    );
    assert!(
        got_v6,
        "reverse ICMPv6 Packet Too Big was not delivered to originating peer"
    );

    // Linux must also absorb the ICMPv4 Frag Needed into route PMTU and reject
    // a follow-up oversized UDP write with EMSGSIZE.
    let err = sender4
        .send(&payload)
        .expect_err("follow-up oversized IPv4 send must fail with EMSGSIZE after PMTU update");
    assert_eq!(err.raw_os_error(), Some(libc::EMSGSIZE));
}
