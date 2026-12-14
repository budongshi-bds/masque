//! Standard request validation preserves legacy framing and the authentication boundary.
use super::*;

#[test]
fn standard_ip_uri_validation_and_legacy_compatibility_over_http3() {
    let fixture = fixture("ip-uri-validation");
    let mut client =
        Client::connect(fixture.peer, &fixture.client_cert, &fixture.client_key).unwrap();
    client.handshake(Duration::from_secs(5)).unwrap();
    client.init_h3().unwrap();
    for (path, expected) in [
        ("/", 400),
        ("/.well-known/masque/ip/", 400),
        ("/.well-known/masque/ip/*/", 400),
        ("/.well-known/masque/ip/*/*/extra", 400),
        ("/.well-known/masque/ip//*/", 400),
        ("/.well-known/masque/ip/*/256/", 400),
        ("/.well-known/masque/ip/192.0.2.1%2F24/*/", 400),
        ("/.well-known/masque/ip/*/*/?target=192.0.2.1", 400),
        ("/.well-known/masque/ip/example.invalid/*/", 501),
        ("/.well-known/masque/ip/*/0/", 501),
        ("/.well-known/masque/ip/127.0.0.1/*/", 403),
        ("/.well-known/masque/ip/10.0.0.0%2F8/*/", 403),
        ("/.well-known/masque/ip/%3A%3Affff%3A127.0.0.1/*/", 403),
    ] {
        let stream = client
            .send_connect_ip_path("connect-ip", path, None)
            .unwrap();
        let headers = client
            .response_headers(stream, Duration::from_secs(5))
            .unwrap();
        let status = headers.iter().find(|(name, _)| name == b":status").unwrap();
        assert_eq!(
            std::str::from_utf8(&status.1).unwrap(),
            expected.to_string(),
            "{path}"
        );
        assert!(headers.iter().all(|(name, _)| {
            ![b"server".as_slice(), b"proxy-status", b"capsule-protocol"].contains(&name.as_slice())
        }));
    }
    let malformed = client
        .send_connect_ip_path("connect-ip", "/.well-known/masque/ip/%XX/*/", None)
        .unwrap();
    assert_eq!(
        client.stream_reset(malformed),
        quiche::h3::WireErrorCode::MessageError as u64
    );
    let stream = client
        .send_connect_ip_path("connect-ip", "/.well-known/masque/ip/%2A/%2a/", None)
        .unwrap();
    assert_eq!(
        client
            .response_status(stream, Duration::from_secs(5))
            .unwrap(),
        200
    );
    let addresses = assigned_addresses(&mut client, stream);
    assert!(addresses.contains(&IpAddress::V4(CLIENT_IPV4.parse().unwrap())));

    // A fresh connection can reclaim the same pinned addresses without
    // confusing the existing pinned-stream ownership on the first one.
    let mut legacy =
        Client::connect(fixture.peer, &fixture.client_cert, &fixture.client_key).unwrap();
    legacy.handshake(Duration::from_secs(5)).unwrap();
    legacy.init_h3().unwrap();
    let stream = legacy
        .send_connect_ip_path("cf-connect-ip", "/", None)
        .unwrap();
    assert_eq!(
        legacy
            .response_status(stream, Duration::from_secs(5))
            .unwrap(),
        200
    );
}

#[test]
fn ip_uri_validation_preserves_http3_stealth_authentication_boundary() {
    let fixture = dual_fixture_with_stealth("ip-uri-stealth", true);
    let mut client = Client::connect_anonymous(fixture.basic_peer).unwrap();
    client.handshake(Duration::from_secs(5)).unwrap();
    client.init_h3().unwrap();
    let wrong = format!(
        "Basic {}",
        STANDARD.encode(format!("{BASIC_USERNAME}:wrong"))
    );
    for credential in [None, Some(wrong.as_str())] {
        for path in [
            "/",
            "/.well-known/masque/ip/*/*/",
            "/.well-known/masque/ip/192.0.2.1/17/",
            "/.well-known/masque/ip/127.0.0.1/*/",
            "/.well-known/masque/ip/example.invalid/*/",
        ] {
            let stream = client
                .send_connect_ip_path("connect-ip", path, credential)
                .unwrap();
            let headers = client
                .response_headers(stream, Duration::from_secs(5))
                .unwrap();
            assert_eq!(
                headers
                    .iter()
                    .find(|(name, _)| name == b":status")
                    .unwrap()
                    .1,
                b"404"
            );
            assert!(headers.iter().all(|(name, _)| {
                ![
                    b"proxy-authenticate".as_slice(),
                    b"proxy-status",
                    b"capsule-protocol",
                ]
                .contains(&name.as_slice())
            }));
        }
    }
    for (path, expected) in [
        ("/", 400),
        ("/.well-known/masque/ip/example.invalid/*/", 501),
        ("/.well-known/masque/ip/*/0/", 501),
        ("/.well-known/masque/ip/127.0.0.1/*/", 403),
        ("/.well-known/masque/ip/*/17/", 200),
        ("/.well-known/masque/ip/*/*/", 200),
    ] {
        let stream = client
            .send_connect_ip_path("connect-ip", path, Some(&fixture.credentials))
            .unwrap();
        assert_eq!(
            client
                .response_status(stream, Duration::from_secs(5))
                .unwrap(),
            expected
        );
    }
}

#[test]
fn standard_ip_query_template_over_http3() {
    let dir = TempDir::new("ip-uri-query");
    let key = p256_key();
    let (cert_path, key_path) = write_pem(
        dir.path(),
        "server",
        &key,
        &self_signed(&key, Some("localhost")),
    );
    let mut config = server_config(cert_path, key_path, ephemeral_addr(), vec![]);
    config.listeners[0].auth.enabled = false;
    config.ip_proxy.uri_template = "/vpn{?target,ipproto}".into();
    let server = spawn_server(config);
    let peer = server.addr();
    let mut client = Client::connect_anonymous(peer).unwrap();
    client.handshake(Duration::from_secs(5)).unwrap();
    client.init_h3().unwrap();
    for (path, expected) in [
        ("/.well-known/masque/ip/*/*/", 400),
        ("/vpn/extra", 400),
        ("/vpn?target=example.invalid", 501),
        ("/vpn?ipproto=0", 501),
        ("/vpn?target=127.0.0.1", 403),
        ("/vpn?ipproto=17", 200),
        ("/vpn?target=192.0.2.1", 200),
        ("/vpn?target=*&target=192.0.2.1", 400),
        ("/vpn?ipproto=", 400),
        ("/vpn?target=%2A&ipproto=%2A", 200),
        ("/vpn", 200),
    ] {
        let stream = client
            .send_connect_ip_path("connect-ip", path, None)
            .unwrap();
        assert_eq!(
            client
                .response_status(stream, Duration::from_secs(5))
                .unwrap(),
            expected,
            "{path}"
        );
    }
}

#[test]
fn scoped_connect_ip_advertises_policy_intersected_routes_and_single_family_leases() {
    let dir = TempDir::new("ip-uri-scoped-h3");
    let key = p256_key();
    let (cert_path, key_path) = write_pem(
        dir.path(),
        "server",
        &key,
        &self_signed(&key, Some("localhost")),
    );
    let mut config = server_config(cert_path, key_path, ephemeral_addr(), vec![]);
    config.listeners[0].auth.enabled = false;
    // Exactly one dynamic IPv4 lease and no IPv6 pool so family mismatch and
    // policy rejections are verified not to consume leases.
    config.ip_proxy.ipv4_pool = "192.0.2.0/30".into();
    config.ip_proxy.ipv6_pool.clear();
    let server = spawn_server(config);
    let mut client = Client::connect_anonymous(server.addr()).unwrap();
    client.handshake(Duration::from_secs(5)).unwrap();
    client.init_h3().unwrap();

    for (path, expected) in [
        ("/.well-known/masque/ip/127.0.0.1/*/", 403),
        ("/.well-known/masque/ip/%3A%3Affff%3A127.0.0.1/*/", 403),
        ("/.well-known/masque/ip/2001%3Adb8%3A%3A1/*/", 503),
    ] {
        let stream = client
            .send_connect_ip_path("connect-ip", path, None)
            .unwrap();
        assert_eq!(
            client
                .response_status(stream, Duration::from_secs(5))
                .unwrap(),
            expected,
            "{path}"
        );
    }

    let stream = client
        .send_connect_ip_path("connect-ip", "/.well-known/masque/ip/192.0.2.1/17/", None)
        .unwrap();
    assert_eq!(
        client
            .response_status(stream, Duration::from_secs(5))
            .unwrap(),
        200
    );
    let frames = client.capsules(stream, 2, Duration::from_secs(5));
    assert_eq!(
        frames.first(),
        Some(&CapsuleFrame::AddressAssign(vec![
            masque::capsule::AssignedAddress {
                request_id: 0,
                ip: IpAddress::V4("192.0.2.2".parse().unwrap()),
                prefix_len: 32,
            }
        ]))
    );
    assert_eq!(
        frames.get(1),
        Some(&CapsuleFrame::RouteAdvertisement(vec![
            masque::capsule::IpAddressRange {
                start: IpAddress::V4("192.0.2.1".parse().unwrap()),
                end: IpAddress::V4("192.0.2.1".parse().unwrap()),
                ip_protocol: 17,
            }
        ]))
    );
}

fn non_adjacent_v4_cidrs(count: usize) -> Vec<String> {
    (0..count)
        .map(|i| {
            let ip = std::net::Ipv4Addr::from(0xc612_0000u32 + (i as u32) * 2);
            format!("{ip}/32")
        })
        .collect()
}

#[test]
fn scoped_connect_ip_rejects_disjoint_lease_family_and_over_256_routes_over_http3() {
    // 1. IPv4-only pool with IPv6-only allow_targets on /*/17/ -> 503, without consuming lease.
    {
        let dir = TempDir::new("ip-uri-disjoint-h3");
        let key = p256_key();
        let (cert_path, key_path) = write_pem(
            dir.path(),
            "server",
            &key,
            &self_signed(&key, Some("localhost")),
        );
        let mut config = server_config(cert_path, key_path, ephemeral_addr(), vec![]);
        config.listeners[0].auth.enabled = false;
        config.ip_proxy.ipv4_pool = "192.0.2.0/30".into();
        config.ip_proxy.ipv6_pool.clear();
        config.ip_proxy.allow_targets = vec!["2001:db8::/48".into()];
        let server = spawn_server(config);
        let mut client = Client::connect_anonymous(server.addr()).unwrap();
        client.handshake(Duration::from_secs(5)).unwrap();
        client.init_h3().unwrap();

        let stream = client
            .send_connect_ip_path("connect-ip", "/.well-known/masque/ip/*/17/", None)
            .unwrap();
        assert_eq!(
            client
                .response_status(stream, Duration::from_secs(5))
                .unwrap(),
            503
        );

        let ok_stream = client
            .send_connect_ip_path("connect-ip", "/.well-known/masque/ip/*/*/", None)
            .unwrap();
        assert_eq!(
            client
                .response_status(ok_stream, Duration::from_secs(5))
                .unwrap(),
            200
        );
    }

    // 2. Boundary checks for 255, 256, and 257 routes (plus 256 IPv4 + 1 IPv6 = 257).
    for (allow_targets, dual_pool, expected_routes) in [
        (non_adjacent_v4_cidrs(255), false, Some(255usize)),
        (non_adjacent_v4_cidrs(256), false, Some(256usize)),
        (non_adjacent_v4_cidrs(257), false, None),
        (
            {
                let mut mixed = non_adjacent_v4_cidrs(256);
                mixed.push("2001:db8::/48".into());
                mixed
            },
            true,
            None,
        ),
    ] {
        let dir = TempDir::new("ip-uri-routes-h3");
        let key = p256_key();
        let (cert_path, key_path) = write_pem(
            dir.path(),
            "server",
            &key,
            &self_signed(&key, Some("localhost")),
        );
        let mut config = server_config(cert_path, key_path, ephemeral_addr(), vec![]);
        config.listeners[0].auth.enabled = false;
        config.ip_proxy.ipv4_pool = "192.0.2.0/30".into();
        if !dual_pool {
            config.ip_proxy.ipv6_pool.clear();
        }
        config.ip_proxy.allow_targets = allow_targets;
        let server = spawn_server(config);
        let mut client = Client::connect_anonymous(server.addr()).unwrap();
        client.handshake(Duration::from_secs(5)).unwrap();
        client.init_h3().unwrap();

        let stream = client
            .send_connect_ip_path("connect-ip", "/.well-known/masque/ip/*/17/", None)
            .unwrap();
        if let Some(expected_count) = expected_routes {
            assert_eq!(
                client
                    .response_status(stream, Duration::from_secs(5))
                    .unwrap(),
                200
            );
            let frames = client.capsules(stream, 2, Duration::from_secs(5));
            match &frames[1] {
                CapsuleFrame::RouteAdvertisement(routes) => {
                    assert_eq!(routes.len(), expected_count);
                    assert!(routes.iter().all(|r| r.ip_protocol == 17));
                }
                other => panic!("expected ROUTE_ADVERTISEMENT, got {other:?}"),
            }
        } else {
            assert_eq!(
                client
                    .response_status(stream, Duration::from_secs(5))
                    .unwrap(),
                503
            );
            let unscoped = client
                .send_connect_ip_path("connect-ip", "/.well-known/masque/ip/*/*/", None)
                .unwrap();
            assert_eq!(
                client
                    .response_status(unscoped, Duration::from_secs(5))
                    .unwrap(),
                200
            );
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires an isolated Linux network namespace and TUN"]
fn scoped_connect_ip_enforces_target_protocol_and_ingress_over_tun() {
    fn build_ipv6_packet(src: Ipv6Addr, dst: Ipv6Addr, next_header: u8, payload: &[u8]) -> Vec<u8> {
        let mut pkt = vec![0; 40 + payload.len()];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        pkt[6] = next_header;
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());
        pkt[40..].copy_from_slice(payload);
        pkt
    }

    fn build_ipv6_udp(
        src: Ipv6Addr,
        dst: Ipv6Addr,
        sport: u16,
        dport: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len = (8 + payload.len()) as u16;
        let mut udp = vec![0; 8 + payload.len()];
        udp[..2].copy_from_slice(&sport.to_be_bytes());
        udp[2..4].copy_from_slice(&dport.to_be_bytes());
        udp[4..6].copy_from_slice(&udp_len.to_be_bytes());
        udp[8..].copy_from_slice(payload);
        let mut csum_in = Vec::with_capacity(40 + udp.len() + 1);
        csum_in.extend_from_slice(&src.octets());
        csum_in.extend_from_slice(&dst.octets());
        csum_in.extend_from_slice(&u32::from(udp_len).to_be_bytes());
        csum_in.extend_from_slice(&[0, 0, 0, 17]);
        csum_in.extend_from_slice(&udp);
        if csum_in.len() % 2 == 1 {
            csum_in.push(0);
        }
        let mut sum: u32 = csum_in
            .chunks_exact(2)
            .map(|p| u32::from(u16::from_be_bytes([p[0], p[1]])))
            .sum();
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        let csum = !(sum as u16);
        udp[6..8].copy_from_slice(&if csum == 0 { 0xffff } else { csum }.to_be_bytes());
        build_ipv6_packet(src, dst, 17, &udp)
    }

    fn build_ipv6_tcp_syn(src: Ipv6Addr, dst: Ipv6Addr, sport: u16, dport: u16) -> Vec<u8> {
        let mut tcp = vec![0u8; 20];
        tcp[..2].copy_from_slice(&sport.to_be_bytes());
        tcp[2..4].copy_from_slice(&dport.to_be_bytes());
        tcp[12] = 0x50;
        tcp[13] = 0x02;
        tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
        let mut csum_in = Vec::with_capacity(40 + tcp.len());
        csum_in.extend_from_slice(&src.octets());
        csum_in.extend_from_slice(&dst.octets());
        csum_in.extend_from_slice(&(tcp.len() as u32).to_be_bytes());
        csum_in.extend_from_slice(&[0, 0, 0, 6]);
        csum_in.extend_from_slice(&tcp);
        let mut sum: u32 = csum_in
            .chunks_exact(2)
            .map(|p| u32::from(u16::from_be_bytes([p[0], p[1]])))
            .sum();
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        tcp[16..18].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        build_ipv6_packet(src, dst, 6, &tcp)
    }

    fn build_ipv6_icmpv6_echo(src: Ipv6Addr, dst: Ipv6Addr, id: u16, seq: u16) -> Vec<u8> {
        let mut icmp = vec![0u8; 8];
        icmp[0] = 128;
        icmp[4..6].copy_from_slice(&id.to_be_bytes());
        icmp[6..8].copy_from_slice(&seq.to_be_bytes());
        let mut csum_in = Vec::with_capacity(40 + icmp.len());
        csum_in.extend_from_slice(&src.octets());
        csum_in.extend_from_slice(&dst.octets());
        csum_in.extend_from_slice(&(icmp.len() as u32).to_be_bytes());
        csum_in.extend_from_slice(&[0, 0, 0, 58]);
        csum_in.extend_from_slice(&icmp);
        let mut sum: u32 = csum_in
            .chunks_exact(2)
            .map(|p| u32::from(u16::from_be_bytes([p[0], p[1]])))
            .sum();
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        icmp[2..4].copy_from_slice(&(!(sum as u16)).to_be_bytes());
        build_ipv6_packet(src, dst, 58, &icmp)
    }

    fn send_packet(client: &mut Client, stream: u64, native: bool, packet: &[u8]) {
        if native {
            let wire = DatagramHeader::new(stream).unwrap().encode(packet);
            client.quic.dgram_send(&wire).unwrap();
        } else {
            let mut payload = vec![0];
            payload.extend_from_slice(packet);
            let mut wire = Vec::new();
            masque::capsule::encoder::encode(&CapsuleFrame::Datagram(payload), &mut wire);
            client
                .h3
                .as_mut()
                .unwrap()
                .send_body(&mut client.quic, stream, &wire, false)
                .unwrap();
        }
    }

    assert_eq!(
        std::env::var("MASQUE_TEST_NETNS").as_deref(),
        Ok("1"),
        "run inside an isolated Linux network namespace"
    );
    let dir = TempDir::new("ip-uri-tun-h3");
    let key = p256_key();
    let (cert, key_path) = write_pem(dir.path(), "server", &key, &self_signed(&key, None));
    let mut config = server_config(cert, key_path, ephemeral_addr(), vec![]);
    config.listeners[0].auth.enabled = false;
    config.ip_proxy.enabled = true;
    config.ip_proxy.require_tun = true;
    config.ip_proxy.tun_offload = std::env::var("MASQUE_IP_TEST_TUN_OFFLOAD").as_deref() == Ok("1");
    let server = spawn_server(config);
    let peer = server.addr();

    let allowed_ip: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let blocked_ip: Ipv6Addr = "2001:db8::2".parse().unwrap();
    let allowed_sock = UdpSocket::bind((allowed_ip, 0)).unwrap();
    let blocked_sock = UdpSocket::bind((blocked_ip, 0)).unwrap();
    let allowed_tcp = std::net::TcpListener::bind((allowed_ip, 0)).unwrap();
    allowed_sock.set_nonblocking(true).unwrap();
    blocked_sock.set_nonblocking(true).unwrap();
    allowed_tcp.set_nonblocking(true).unwrap();
    let allowed_port = allowed_sock.local_addr().unwrap().port();
    let blocked_port = blocked_sock.local_addr().unwrap().port();
    let tcp_port = allowed_tcp.local_addr().unwrap().port();

    for native in [false, true] {
        let mut client = Client::connect_with_transport(
            peer,
            None,
            None,
            false,
            "127.0.0.1".parse().unwrap(),
            native,
            262_144,
        )
        .unwrap();
        client.handshake(Duration::from_secs(5)).unwrap();
        client.init_h3().unwrap();

        let stream = client
            .send_connect_ip_path(
                "connect-ip",
                "/.well-known/masque/ip/2001%3Adb8%3A%3A1/17/",
                None,
            )
            .unwrap();
        assert_eq!(
            client
                .response_status(stream, Duration::from_secs(5))
                .unwrap(),
            200
        );
        let frames = client.capsules(stream, 2, Duration::from_secs(5));
        let source = match &frames[0] {
            CapsuleFrame::AddressAssign(addrs) => {
                assert_eq!(addrs.len(), 1);
                match &addrs[0].ip {
                    IpAddress::V6(ip) => *ip,
                    other => panic!("expected IPv6-only lease, got {other:?}"),
                }
            }
            other => panic!("expected ADDRESS_ASSIGN, got {other:?}"),
        };
        let client_port = 49152;

        send_packet(
            &mut client,
            stream,
            native,
            &build_ipv6_udp(source, blocked_ip, client_port, blocked_port, b"blocked"),
        );
        send_packet(
            &mut client,
            stream,
            native,
            &build_ipv6_tcp_syn(source, allowed_ip, client_port, tcp_port),
        );
        send_packet(
            &mut client,
            stream,
            native,
            &build_ipv6_icmpv6_echo(source, allowed_ip, 0x1234, 1),
        );
        let mut non_initial = vec![0; 16];
        non_initial[0] = 17;
        non_initial[2..4].copy_from_slice(&8u16.to_be_bytes());
        send_packet(
            &mut client,
            stream,
            native,
            &build_ipv6_packet(source, allowed_ip, 44, &non_initial),
        );
        blocked_sock
            .send_to(b"unsolicited-ingress", (source, client_port))
            .unwrap();
        send_packet(
            &mut client,
            stream,
            native,
            &build_ipv6_udp(
                source,
                allowed_ip,
                client_port,
                allowed_port,
                b"scoped-hello",
            ),
        );
        client.flush().unwrap();

        let deadline = Instant::now() + Duration::from_secs(3);
        let target_peer = loop {
            let mut buf = [0u8; 64];
            match allowed_sock.recv_from(&mut buf) {
                Ok((n, from)) => {
                    assert_eq!(&buf[..n], b"scoped-hello");
                    assert_eq!(from.ip(), source);
                    break from;
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(
                        Instant::now() < deadline,
                        "allowed packet never arrived (native={native})"
                    );
                    client.drive().unwrap();
                }
                Err(error) => panic!("recv_from failed: {error}"),
            }
        };
        let mut blocked_buf = [0u8; 64];
        assert!(
            matches!(
                blocked_sock.recv_from(&mut blocked_buf),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock
            ),
            "out-of-scope target received packet (native={native})"
        );
        assert!(
            matches!(
                allowed_tcp.accept(),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock
            ),
            "out-of-scope TCP SYN reached allowed target (native={native})"
        );
        allowed_sock.send_to(b"scoped-reply", target_peer).unwrap();

        let reply_deadline = Instant::now() + Duration::from_secs(3);
        let mut dgram_buf = [0u8; 4096];
        let mut body_buf = [0u8; 4096];
        let mut decoder = CapsuleDecoder::new();
        let mut got_udp_reply = false;
        let mut got_icmp_reply = false;
        while (!got_udp_reply || !got_icmp_reply) && Instant::now() < reply_deadline {
            client.drive().unwrap();
            let mut inspect_pkt = |inner: &[u8]| {
                if inner.len() >= 48 && (inner[0] >> 4) == 6 {
                    let src = Ipv6Addr::from(<[u8; 16]>::try_from(&inner[8..24]).unwrap());
                    assert_ne!(
                        src, blocked_ip,
                        "out-of-scope ingress leaked (native={native})"
                    );
                    if src == allowed_ip
                        && inner[6] == 17
                        && inner.len() > 48
                        && &inner[48..] == b"scoped-reply"
                    {
                        got_udp_reply = true;
                    }
                    if src == allowed_ip
                        && inner[6] == 58
                        && inner[40] == 129
                        && inner[44..48] == [0x12, 0x34, 0x00, 0x01]
                    {
                        got_icmp_reply = true;
                    }
                }
            };
            if native {
                while let Ok(len) = client.quic.dgram_recv(&mut dgram_buf) {
                    let wire = &dgram_buf[..len];
                    if let Ok((sid, hlen)) = masque::datagram::decode_stream_id(wire)
                        && sid == stream
                        && let Ok((0, clen)) = masque_wire::varint::decode(&wire[hlen..])
                    {
                        inspect_pkt(&wire[hlen + clen..]);
                    }
                }
            } else {
                while client.h3.as_mut().unwrap().poll(&mut client.quic).is_ok() {}
                while let Ok(len) =
                    client
                        .h3
                        .as_mut()
                        .unwrap()
                        .recv_body(&mut client.quic, stream, &mut body_buf)
                {
                    if let Ok(frames) = decoder.decode(&body_buf[..len]) {
                        for frame in frames {
                            if let CapsuleFrame::Datagram(data) = frame
                                && let Ok((0, clen)) = masque_wire::varint::decode(&data)
                            {
                                inspect_pkt(&data[clen..]);
                            }
                        }
                    }
                }
            }
        }
        assert!(
            got_udp_reply,
            "allowed scoped UDP reply was not received (native={native})"
        );
        assert!(
            got_icmp_reply,
            "allowed scoped ICMPv6 Echo reply was not received (native={native})"
        );
    }
}

#[test]
fn connect_ip_oversized_native_datagram_returns_rate_limited_icmp_ptb_over_http3() {
    use std::net::Ipv6Addr;

    fn make_v4_udp(
        src: std::net::Ipv4Addr,
        dst: std::net::Ipv4Addr,
        df: bool,
        total_len: usize,
    ) -> Vec<u8> {
        let mut pkt = vec![0x42u8; total_len];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        pkt[6..8].copy_from_slice(&(if df { 0x4000u16 } else { 0 }).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt
    }

    fn make_v6_udp(src: Ipv6Addr, dst: Ipv6Addr, total_len: usize) -> Vec<u8> {
        let mut pkt = vec![0x24u8; total_len];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&((total_len - 40) as u16).to_be_bytes());
        pkt[6] = 17;
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());
        pkt
    }

    let dir = TempDir::new("h3-ip-ptb");
    let key = p256_key();
    let (cert_path, key_path) = write_pem(
        dir.path(),
        "server",
        &key,
        &self_signed(&key, Some("localhost")),
    );
    let mut config = server_config(cert_path, key_path, ephemeral_addr(), vec![]);
    config.listeners[0].auth.enabled = false;
    config.quic.max_datagram_size = 1500;
    config.ip_proxy.tun_mtu = 1280;
    config.observability.listen_addr = Some(ephemeral_addr());
    let v4_net: ipnet::Ipv4Net = config.ip_proxy.ipv4_pool.parse().unwrap();
    let v6_net: ipnet::Ipv6Net = config.ip_proxy.ipv6_pool.parse().unwrap();
    let gw_v4 = std::net::Ipv4Addr::from(u32::from(v4_net.network()) | 1);
    let gw_v6 = Ipv6Addr::from(u128::from(v6_net.network()) | 1);

    let server = spawn_server_with_observability(config);
    let mut client = Client::connect_anonymous_with_mtu(server.addr(), 1500).unwrap();
    client.handshake(Duration::from_secs(5)).unwrap();
    client.init_h3().unwrap();
    let stream = client.send_connect_ip("connect-ip").unwrap();
    assert_eq!(
        client
            .response_status(stream, Duration::from_secs(5))
            .unwrap(),
        200
    );
    let frames = client.capsules(stream, 2, Duration::from_secs(5));
    let CapsuleFrame::AddressAssign(assigned) = &frames[0] else {
        panic!("expected ADDRESS_ASSIGN");
    };
    let client_v4 = assigned
        .iter()
        .find_map(|entry| match entry.ip {
            IpAddress::V4(ip) => Some(ip),
            IpAddress::V6(_) => None,
        })
        .unwrap();
    let client_v6 = assigned
        .iter()
        .find_map(|entry| match entry.ip {
            IpAddress::V6(ip) => Some(ip),
            IpAddress::V4(_) => None,
        })
        .unwrap();

    let header = masque::datagram::DatagramHeader::new(stream).unwrap();
    let remote_v4 = std::net::Ipv4Addr::new(198, 51, 100, 20);
    let remote_v6: Ipv6Addr = "2001:db8::20".parse().unwrap();

    let mut icmp4_err_pkt = make_v4_udp(client_v4, remote_v4, true, 1350);
    icmp4_err_pkt[9] = 1;
    icmp4_err_pkt[20] = 3;

    let mut icmp6_err_pkt = make_v6_udp(client_v6, remote_v6, 1350);
    icmp6_err_pkt[6] = 58;
    icmp6_err_pkt[40] = 2;

    for bad in [
        make_v4_udp(
            std::net::Ipv4Addr::new(198, 51, 100, 99),
            remote_v4,
            true,
            1350,
        ),
        make_v4_udp(client_v4, std::net::Ipv4Addr::new(127, 0, 0, 1), true, 1350),
        make_v6_udp(client_v6, "::1".parse().unwrap(), 1350),
        make_v4_udp(client_v4, remote_v4, false, 1350),
        icmp4_err_pkt,
        icmp6_err_pkt,
    ] {
        client.quic.dgram_send(&header.encode(&bad)).unwrap();
    }
    client.drive().unwrap();

    let valid_v4 = make_v4_udp(client_v4, remote_v4, true, 1350);
    let valid_v6 = make_v6_udp(client_v6, remote_v6, 1350);
    client.quic.dgram_send(&header.encode(&valid_v4)).unwrap();
    client.quic.dgram_send(&header.encode(&valid_v6)).unwrap();
    for _ in 0..10 {
        client.quic.dgram_send(&header.encode(&valid_v4)).unwrap();
    }

    let mut dgram_buf = [0u8; 2048];
    let mut ptbs = Vec::new();
    let start = std::time::Instant::now();
    let mut last_recv = std::time::Instant::now();
    while start.elapsed() < Duration::from_secs(3)
        && (ptbs.len() < 8 || last_recv.elapsed() < Duration::from_millis(120))
    {
        client.drive().unwrap();
        while let Ok(len) = client.quic.dgram_recv(&mut dgram_buf) {
            let wire = &dgram_buf[..len];
            if let Ok((sid, hlen)) = masque::datagram::decode_stream_id(wire)
                && sid == stream
                && let Ok((0, clen)) = masque_wire::varint::decode(&wire[hlen..])
            {
                ptbs.push(wire[hlen + clen..].to_vec());
                last_recv = std::time::Instant::now();
            }
        }
    }
    assert_eq!(ptbs.len(), 8);

    let ptb4 = ptbs
        .iter()
        .find(|p| (p[0] >> 4) == 4)
        .expect("missing HTTP/3 ICMPv4 Frag Needed");
    assert_eq!(masque::icmp::internet_checksum(&[&ptb4[..20]]), 0);
    assert_eq!(masque::icmp::internet_checksum(&[&ptb4[20..]]), 0);
    assert_eq!(u16::from_be_bytes([ptb4[26], ptb4[27]]), 1280);
    assert_eq!(ptb4[12..16], gw_v4.octets());

    let ptb6 = ptbs
        .iter()
        .find(|p| (p[0] >> 4) == 6)
        .expect("missing HTTP/3 ICMPv6 PTB");
    let upper_len = ((ptb6.len() - 40) as u32).to_be_bytes();
    assert_eq!(
        masque::icmp::internet_checksum(&[&ptb6[8..40], &upper_len, &[0, 0, 0, 58], &ptb6[40..]]),
        0
    );
    assert_eq!(
        u32::from_be_bytes([ptb6[44], ptb6[45], ptb6[46], ptb6[47]]),
        1280
    );
    assert_eq!(ptb6[8..24], gw_v6.octets());

    let rendered = support::scrape_metrics(server.observability().unwrap());
    assert!(
        rendered.contains("reason=\"ip_tun_oversize\"} 15\n"),
        "expected 15 valid oversized egress packets:\n{rendered}"
    );
    assert!(
        rendered.contains("masque_ip_icmp_ptb_sent_total")
            && rendered.contains("direction=\"to_client\"} 8\n"),
        "expected 8 burst-capped PTBs:\n{rendered}"
    );
}

#[test]
fn dplpmtud_configuration_and_migration_revalidation_over_http3() {
    let dir = TempDir::new("h3-dplpmtud-migrate");
    let key = p256_key();
    let (cert_path, key_path) = write_pem(
        dir.path(),
        "server",
        &key,
        &self_signed(&key, Some("localhost")),
    );
    let mut config = server_config(cert_path, key_path, ephemeral_addr(), vec![]);
    config.listeners[0].auth.enabled = false;
    config.quic.discover_pmtu = true;
    config.quic.pmtud_max_probes = 2;
    config.quic.max_datagram_size = 1450;
    config.observability.listen_addr = Some(ephemeral_addr());

    let server = spawn_server_with_observability(config);
    let mut client = Client::connect_anonymous_with_mtu(server.addr(), 1450).unwrap();
    client.handshake(Duration::from_secs(5)).unwrap();
    client.init_h3().unwrap();

    let first_stream = client.send_connect_ip("connect-ip").unwrap();
    assert_eq!(
        client
            .response_status(first_stream, Duration::from_secs(5))
            .unwrap(),
        200
    );
    let _ = client.capsules(first_stream, 2, Duration::from_secs(5));

    let obs_addr = server.observability().unwrap();
    let path_event_count = |event: &str| -> u64 {
        let needle = format!("event=\"{event}\"");
        support::scrape_metrics(obs_addr)
            .lines()
            .filter(|line| {
                line.starts_with("masque_quic_path_events_total{") && line.contains(&needle)
            })
            .filter_map(|line| line.rsplit(' ').next()?.parse::<u64>().ok())
            .sum()
    };

    let poll_deadline = std::time::Instant::now() + Duration::from_secs(3);
    while path_event_count("pmtu_updated") < 1 && std::time::Instant::now() < poll_deadline {
        client.drive().unwrap();
        std::thread::sleep(Duration::from_millis(5));
    }
    let pmtu_before = path_event_count("pmtu_updated");
    assert!(
        pmtu_before >= 1,
        "expected initial pmtu_updated event before migration:\n{}",
        support::scrape_metrics(obs_addr)
    );

    let replacement = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    replacement.connect(server.addr()).unwrap();
    replacement
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let old_sock = client
        .migrate_to_socket(replacement, Duration::from_secs(5))
        .unwrap();

    let later_stream = client.send_connect_ip("connect-ip").unwrap();
    assert_eq!(
        client
            .response_status(later_stream, Duration::from_secs(5))
            .unwrap(),
        200
    );
    let mig1_deadline = std::time::Instant::now() + Duration::from_secs(3);
    while path_event_count("peer_migrated") < 1 && std::time::Instant::now() < mig1_deadline {
        client.drive().unwrap();
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(
        path_event_count("peer_migrated") >= 1,
        "expected first peer_migrated path event:\n{}",
        support::scrape_metrics(obs_addr)
    );

    // Returning to the original validated 4-tuple exercises server PMTU revalidation on an active PMTUD path.
    let _alt_sock = client
        .migrate_to_socket(old_sock, Duration::from_secs(5))
        .unwrap();
    let return_stream = client.send_connect_ip("connect-ip").unwrap();
    assert_eq!(
        client
            .response_status(return_stream, Duration::from_secs(5))
            .unwrap(),
        200
    );

    let mig2_deadline = std::time::Instant::now() + Duration::from_secs(3);
    while (path_event_count("peer_migrated") < 2
        || path_event_count("pmtu_updated") < pmtu_before + 2)
        && std::time::Instant::now() < mig2_deadline
    {
        client.drive().unwrap();
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(!client.quic.is_closed());

    let rendered = support::scrape_metrics(obs_addr);
    assert!(
        path_event_count("peer_migrated") >= 2,
        "expected at least 2 peer_migrated events:\n{rendered}"
    );
    assert!(
        path_event_count("pmtu_updated") >= pmtu_before + 2,
        "expected PMTU revalidation reset and re-probe events (before={pmtu_before}):\n{rendered}"
    );
}

#[test]
fn connect_ip_oversized_h3_capsule_returns_rate_limited_icmp_ptb_without_resetting_stream() {
    use std::net::Ipv6Addr;

    fn make_v4_udp(src: std::net::Ipv4Addr, dst: std::net::Ipv4Addr, total_len: usize) -> Vec<u8> {
        let mut pkt = vec![0x42u8; total_len];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt
    }

    fn make_v6_udp(src: Ipv6Addr, dst: Ipv6Addr, total_len: usize) -> Vec<u8> {
        let mut pkt = vec![0x24u8; total_len];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&((total_len - 40) as u16).to_be_bytes());
        pkt[6] = 17;
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());
        pkt
    }

    fn encode_ip_capsule(pkt: &[u8]) -> Vec<u8> {
        let mut payload = Vec::with_capacity(1 + pkt.len());
        payload.push(0);
        payload.extend_from_slice(pkt);
        let mut wire = Vec::new();
        masque::capsule::encoder::encode(&CapsuleFrame::Datagram(payload), &mut wire);
        wire
    }

    fn send_body_all(client: &mut Client, stream: u64, mut wire: &[u8]) {
        while !wire.is_empty() {
            match client
                .h3
                .as_mut()
                .unwrap()
                .send_body(&mut client.quic, stream, wire, false)
            {
                Ok(n) => wire = &wire[n..],
                Err(quiche::h3::Error::Done) => {}
                Err(e) => panic!("send_body failed: {e}"),
            }
            client.drive().unwrap();
        }
    }

    let dir = TempDir::new("h3-capsule-ptb");
    let key = p256_key();
    let (cert_path, key_path) = write_pem(
        dir.path(),
        "server",
        &key,
        &self_signed(&key, Some("localhost")),
    );
    let mut config = server_config(cert_path, key_path, ephemeral_addr(), vec![]);
    config.listeners[0].auth.enabled = false;
    config.quic.max_datagram_size = 1500;
    config.ip_proxy.tun_mtu = 1280;
    config.observability.listen_addr = Some(ephemeral_addr());
    let gw_v4 = {
        let v4_net: ipnet::Ipv4Net = config.ip_proxy.ipv4_pool.parse().unwrap();
        std::net::Ipv4Addr::from(u32::from(v4_net.network()) | 1)
    };
    let gw_v6 = {
        let v6_net: ipnet::Ipv6Net = config.ip_proxy.ipv6_pool.parse().unwrap();
        Ipv6Addr::from(u128::from(v6_net.network()) | 1)
    };

    let server = spawn_server_with_observability(config);
    let mut client = Client::connect_with_windows_and_mtu(
        server.addr(),
        None,
        None,
        false,
        "127.0.0.1".parse().unwrap(),
        false,
        262_144,
        1_048_576,
        1500,
    )
    .unwrap();
    client.handshake(Duration::from_secs(5)).unwrap();
    client.init_h3().unwrap();
    let stream = client.send_connect_ip("connect-ip").unwrap();
    assert_eq!(
        client
            .response_status(stream, Duration::from_secs(5))
            .unwrap(),
        200
    );
    let setup = client.capsules(stream, 2, Duration::from_secs(5));
    let CapsuleFrame::AddressAssign(assigned) = &setup[0] else {
        panic!("expected ADDRESS_ASSIGN");
    };
    let client_v4 = assigned
        .iter()
        .find_map(|entry| match entry.ip {
            IpAddress::V4(ip) => Some(ip),
            IpAddress::V6(_) => None,
        })
        .unwrap();
    let client_v6 = assigned
        .iter()
        .find_map(|entry| match entry.ip {
            IpAddress::V6(ip) => Some(ip),
            IpAddress::V4(_) => None,
        })
        .unwrap();

    let v4_big = make_v4_udp(client_v4, std::net::Ipv4Addr::new(198, 51, 100, 20), 1350);
    let v6_big = make_v6_udp(client_v6, "2001:db8::20".parse().unwrap(), 1350);
    send_body_all(&mut client, stream, &encode_ip_capsule(&v4_big));
    send_body_all(&mut client, stream, &encode_ip_capsule(&v6_big));
    for _ in 0..10 {
        send_body_all(&mut client, stream, &encode_ip_capsule(&v4_big));
    }

    let mut decoder = CapsuleDecoder::new();
    let mut buf = [0u8; 4096];
    let mut ptbs = Vec::new();
    let start = Instant::now();
    let mut last_recv = Instant::now();
    while start.elapsed() < Duration::from_secs(3)
        && (ptbs.len() < 8 || last_recv.elapsed() < Duration::from_millis(120))
    {
        client.drive().unwrap();
        loop {
            match client.h3.as_mut().unwrap().poll(&mut client.quic) {
                Ok((id, quiche::h3::Event::Reset(code))) if id == stream => {
                    panic!("oversized H3 IP capsule reset stream with {code}");
                }
                Ok(_) => {}
                Err(quiche::h3::Error::Done) => break,
                Err(_) => break,
            }
        }
        while let Ok(n) = client
            .h3
            .as_mut()
            .unwrap()
            .recv_body(&mut client.quic, stream, &mut buf)
        {
            match decoder.decode(&buf[..n]) {
                Ok(frames) => {
                    for frame in frames {
                        if let CapsuleFrame::Datagram(raw) = frame
                            && raw.first() == Some(&0)
                        {
                            ptbs.push(raw[1..].to_vec());
                            last_recv = Instant::now();
                        }
                    }
                }
                Err(DecodeError::Incomplete) => {}
                Err(err) => panic!("unexpected capsule decode error: {err:?}"),
            }
        }
    }
    assert_eq!(ptbs.len(), 8);

    let ptb4 = ptbs
        .iter()
        .find(|p| (p[0] >> 4) == 4)
        .expect("missing H3 capsule ICMPv4 Frag Needed");
    assert_eq!(ptb4[12..16], gw_v4.octets());
    assert_eq!(u16::from_be_bytes([ptb4[26], ptb4[27]]), 1280);
    assert_eq!(masque::icmp::internet_checksum(&[&ptb4[..20]]), 0);
    assert_eq!(masque::icmp::internet_checksum(&[&ptb4[20..]]), 0);

    let ptb6 = ptbs
        .iter()
        .find(|p| (p[0] >> 4) == 6)
        .expect("missing H3 capsule ICMPv6 PTB");
    assert_eq!(ptb6[8..24], gw_v6.octets());
    assert_eq!(
        u32::from_be_bytes([ptb6[44], ptb6[45], ptb6[46], ptb6[47]]),
        1280
    );

    // Confirm the CONNECT-IP stream remained open and healthy after oversized packets.
    let mut addr_req = Vec::new();
    masque::capsule::encoder::encode(
        &CapsuleFrame::AddressRequest(vec![masque::capsule::AssignedAddress {
            request_id: 91,
            ip: IpAddress::V4(std::net::Ipv4Addr::UNSPECIFIED),
            prefix_len: 32,
        }]),
        &mut addr_req,
    );
    send_body_all(&mut client, stream, &addr_req);
    let follow_up = client.capsules(stream, 1, Duration::from_secs(3));
    assert!(matches!(
        follow_up.first(),
        Some(CapsuleFrame::AddressAssign(_))
    ));

    let rendered = support::scrape_metrics(server.observability().unwrap());
    assert!(
        rendered.contains("reason=\"ip_tun_oversize\"} 12\n"),
        "expected 12 oversized capsule packets recorded:\n{rendered}"
    );
    assert!(
        rendered.contains("direction=\"to_client\"} 8\n"),
        "expected 8 capsule PTBs sent:\n{rendered}"
    );

    // Capsules exceeding the 64 KiB decode safety cap must still reset the stream.
    let mut over_cap_wire = Vec::new();
    masque::capsule::encoder::encode(
        &CapsuleFrame::Datagram(vec![0u8; 66_000]),
        &mut over_cap_wire,
    );
    let mut pos = 0;
    while pos < over_cap_wire.len() {
        match client.h3.as_mut().unwrap().send_body(
            &mut client.quic,
            stream,
            &over_cap_wire[pos..],
            false,
        ) {
            Ok(n) => pos += n,
            Err(quiche::h3::Error::Done) => {}
            Err(_) => break,
        }
        client.drive().unwrap();
    }
    assert_eq!(
        client.stream_reset(stream),
        quiche::h3::WireErrorCode::MessageError as u64
    );
}

#[test]
fn connect_ip_ipv6_native_datagram_aborts_below_min_mtu_while_ipv4_and_capsules_survive() {
    let dir = TempDir::new("h3-v6-min-mtu");
    let key = p256_key();
    let (cert_path, key_path) = write_pem(
        dir.path(),
        "server",
        &key,
        &self_signed(&key, Some("localhost")),
    );
    let mut config = server_config(cert_path, key_path, ephemeral_addr(), vec![]);
    config.listeners[0].auth.enabled = false;
    config.quic.max_datagram_size = 1200;
    config.ip_proxy.ipv4_pool = "192.0.2.0/30".into();
    config.ip_proxy.ipv6_pool = "fd00:99::/126".into();
    let server = spawn_server(config);

    // 1. Native QUIC DATAGRAM listener at max_datagram_size=1200 cannot carry IPv6 1280 MTU:
    //    both unscoped (dual-stack) and IPv6-only requests must abort with ConnectError
    //    without leaking leases, whereas IPv4-only requests succeed on the sole /30 lease.
    let mut native_client = Client::connect_anonymous_with_mtu(server.addr(), 1200).unwrap();
    native_client.handshake(Duration::from_secs(5)).unwrap();
    native_client.init_h3().unwrap();

    let dual_stream = native_client.send_connect_ip("connect-ip").unwrap();
    assert_eq!(
        native_client.stream_reset(dual_stream),
        quiche::h3::WireErrorCode::ConnectError as u64
    );

    let v6_stream = native_client
        .send_connect_ip_path(
            "connect-ip",
            "/.well-known/masque/ip/2001%3Adb8%3A%3A1/*/",
            None,
        )
        .unwrap();
    assert_eq!(
        native_client.stream_reset(v6_stream),
        quiche::h3::WireErrorCode::ConnectError as u64
    );

    let v4_stream = native_client
        .send_connect_ip_path("connect-ip", "/.well-known/masque/ip/0.0.0.0%2F0/*/", None)
        .unwrap();
    assert_eq!(
        native_client
            .response_status(v4_stream, Duration::from_secs(5))
            .unwrap(),
        200
    );
    let v4_addrs = assigned_addresses(&mut native_client, v4_stream);
    assert_eq!(v4_addrs, vec![IpAddress::V4("192.0.2.2".parse().unwrap())]);
    let _ = native_client
        .quic
        .stream_shutdown(v4_stream, quiche::Shutdown::Read, 0);
    let _ = native_client
        .quic
        .stream_shutdown(v4_stream, quiche::Shutdown::Write, 0);
    let _ = native_client.flush();
    for _ in 0..3 {
        let _ = native_client.drive();
        std::thread::sleep(Duration::from_millis(10));
    }
    drop(native_client);

    // Capsule fallback on the same 1200-byte listener must still negotiate IPv6
    // cleanly without having leaked the /126 IPv6 or /30 IPv4 leases above.
    let mut capsule_client = Client::connect_with_windows_and_mtu(
        server.addr(),
        None,
        None,
        false,
        "127.0.0.1".parse().unwrap(),
        false,
        262_144,
        1_048_576,
        1200,
    )
    .unwrap();
    capsule_client.handshake(Duration::from_secs(5)).unwrap();
    capsule_client.init_h3().unwrap();
    let capsule_stream = capsule_client.send_connect_ip("connect-ip").unwrap();
    assert_eq!(
        capsule_client
            .response_status(capsule_stream, Duration::from_secs(5))
            .unwrap(),
        200
    );
    let capsule_addrs = assigned_addresses(&mut capsule_client, capsule_stream);
    assert!(capsule_addrs.contains(&IpAddress::V6("fd00:99::2".parse().unwrap())));
}

#[test]
fn dplpmtud_immediate_connect_ip_defers_during_probing_and_succeeds_consistently() {
    let dir = TempDir::new("h3-dplpmtud-immediate");
    let key = p256_key();
    let (cert_path, key_path) = write_pem(
        dir.path(),
        "server",
        &key,
        &self_signed(&key, Some("localhost")),
    );
    let mut config = server_config(cert_path, key_path, ephemeral_addr(), vec![]);
    config.listeners[0].auth.enabled = false;
    config.quic.discover_pmtu = true;
    config.quic.pmtud_max_probes = 2;
    config.quic.max_datagram_size = 1450;
    config.server.max_connections_per_ip = 32;
    config.ip_proxy.ipv4_pool = "192.0.2.0/24".into();
    config.ip_proxy.ipv6_pool = "fd00:98::/120".into();
    let server = spawn_server(config);
    let server_addr = server.addr();

    // Run 24 immediate CONNECT-IP handshakes in concurrent cohorts so none fail
    // with H3_CONNECT_ERROR while quiche finishes its initial 1200->1450 probe.
    for _batch in 0..4 {
        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..6)
                .map(|_| {
                    scope.spawn(move || {
                        let mut client =
                            Client::connect_anonymous_with_mtu(server_addr, 1450).unwrap();
                        client.handshake(Duration::from_secs(5)).unwrap();
                        client.init_h3().unwrap();
                        let stream = client.send_connect_ip("connect-ip").unwrap();
                        assert_eq!(
                            client
                                .response_status(stream, Duration::from_secs(5))
                                .unwrap(),
                            200
                        );
                        let addrs = assigned_addresses(&mut client, stream);
                        assert!(addrs.iter().any(|ip| matches!(ip, IpAddress::V4(_))));
                        assert!(addrs.iter().any(|ip| matches!(ip, IpAddress::V6(_))));
                    })
                })
                .collect();
            for handle in handles {
                handle.join().unwrap();
            }
        });
    }

    // Even with discover_pmtu=true, a 1200-byte ceiling can never reach 1280 and
    // must abort IPv6 immediately without waiting out the 5s probe deadline.
    let mut narrow_cfg = server_config(
        dir.path().join("server.crt"),
        dir.path().join("server.key"),
        ephemeral_addr(),
        vec![],
    );
    narrow_cfg.listeners[0].auth.enabled = false;
    narrow_cfg.quic.discover_pmtu = true;
    narrow_cfg.quic.pmtud_max_probes = 2;
    narrow_cfg.quic.max_datagram_size = 1200;
    narrow_cfg.ip_proxy.ipv4_pool = "192.0.2.0/30".into();
    narrow_cfg.ip_proxy.ipv6_pool = "fd00:99::/126".into();
    let narrow_server = spawn_server(narrow_cfg);

    let mut narrow_client = Client::connect_anonymous_with_mtu(narrow_server.addr(), 1450).unwrap();
    narrow_client.handshake(Duration::from_secs(5)).unwrap();
    narrow_client.init_h3().unwrap();
    let start = Instant::now();
    let v6_stream = narrow_client
        .send_connect_ip_path(
            "connect-ip",
            "/.well-known/masque/ip/2001%3Adb8%3A%3A1/*/",
            None,
        )
        .unwrap();
    assert_eq!(
        narrow_client.stream_reset(v6_stream),
        quiche::h3::WireErrorCode::ConnectError as u64
    );
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "narrow ceiling should abort immediately instead of waiting for PMTUD deadline ({:?})",
        start.elapsed()
    );
}

fn spawn_1200_blackhole_relay(
    target: SocketAddr,
) -> (
    SocketAddr,
    std::sync::Arc<std::sync::atomic::AtomicBool>,
    std::thread::JoinHandle<()>,
) {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let relay = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    relay
        .set_read_timeout(Some(Duration::from_millis(25)))
        .unwrap();
    let relay_addr = relay.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);
    let handle = std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        let mut client_addr: Option<SocketAddr> = None;
        while !stop_flag.load(Ordering::Relaxed) {
            let Ok((len, src)) = relay.recv_from(&mut buf) else {
                continue;
            };
            if src == target {
                if len <= 1200
                    && let Some(peer) = client_addr
                {
                    let _ = relay.send_to(&buf[..len], peer);
                }
            } else {
                client_addr = Some(src);
                if len <= 1200 {
                    let _ = relay.send_to(&buf[..len], target);
                }
            }
        }
    });
    (relay_addr, stop, handle)
}

#[test]
fn dplpmtud_1200_byte_blackhole_path_aborts_ipv6_before_200() {
    use std::sync::atomic::Ordering;

    let dir = TempDir::new("h3-dplpmtud-1200-blackhole");
    let key = p256_key();
    let (cert_path, key_path) = write_pem(
        dir.path(),
        "server",
        &key,
        &self_signed(&key, Some("localhost")),
    );
    let mut config = server_config(cert_path, key_path, ephemeral_addr(), vec![]);
    config.listeners[0].auth.enabled = false;
    config.quic.discover_pmtu = true;
    config.quic.pmtud_max_probes = 2;
    config.quic.max_datagram_size = 1450;
    config.server.max_connections_per_ip = 32;
    config.ip_proxy.ipv4_pool = "192.0.2.0/24".into();
    config.ip_proxy.ipv6_pool = "fd00:98::/120".into();
    let server = spawn_server(config);
    let server_addr = server.addr();

    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(move || {
                    let (relay_addr, stop, relay_thread) = spawn_1200_blackhole_relay(server_addr);
                    let mut client = Client::connect_anonymous_with_mtu(relay_addr, 1450).unwrap();
                    client.handshake(Duration::from_secs(5)).unwrap();
                    client.init_h3().unwrap();
                    // Let handshake confirmation complete so the server puts a 1450-byte
                    // DPLPMTUD probe in flight (dropped by the 1200-byte relay) before
                    // sending CONNECT-IP.
                    for _ in 0..3 {
                        let _ = client.drive();
                        std::thread::sleep(Duration::from_millis(10));
                    }

                    let stream = client.send_connect_ip("connect-ip").unwrap();
                    let deadline = Instant::now() + Duration::from_secs(10);
                    let mut reset_code = None;
                    while Instant::now() < deadline && reset_code.is_none() {
                        loop {
                            match client.h3.as_mut().unwrap().poll(&mut client.quic) {
                                Ok((id, quiche::h3::Event::Headers { list, .. }))
                                    if id == stream =>
                                {
                                    panic!(
                                        "server must not send response headers over 1200-byte path during probing: {list:?}"
                                    );
                                }
                                Ok((id, quiche::h3::Event::Reset(code))) if id == stream => {
                                    reset_code = Some(code);
                                    break;
                                }
                                Ok(_) => {}
                                Err(quiche::h3::Error::Done) => break,
                                Err(e) => panic!("HTTP/3 poll error: {e}"),
                            }
                        }
                        client.drive().unwrap();
                    }
                    stop.store(true, Ordering::Relaxed);
                    relay_thread.join().unwrap();
                    assert_eq!(
                        reset_code,
                        Some(quiche::h3::WireErrorCode::ConnectError as u64),
                        "dual-stack CONNECT-IP over 1200-byte path must abort with ConnectError"
                    );
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }
    });

    // IPv4-only CONNECT-IP on the same 1200-byte blackhole path still succeeds with 200 OK.
    let (relay_addr, stop, relay_thread) = spawn_1200_blackhole_relay(server_addr);
    let mut v4_client = Client::connect_anonymous_with_mtu(relay_addr, 1450).unwrap();
    v4_client.handshake(Duration::from_secs(5)).unwrap();
    v4_client.init_h3().unwrap();
    let v4_stream = v4_client
        .send_connect_ip_path("connect-ip", "/.well-known/masque/ip/0.0.0.0%2F0/*/", None)
        .unwrap();
    assert_eq!(
        v4_client
            .response_status(v4_stream, Duration::from_secs(5))
            .unwrap(),
        200
    );
    let addrs = assigned_addresses(&mut v4_client, v4_stream);
    assert_eq!(addrs.len(), 1);
    assert!(matches!(addrs[0], IpAddress::V4(_)));
    stop.store(true, Ordering::Relaxed);
    relay_thread.join().unwrap();
}

pub(super) fn migrate_to_peer_socket(
    client: &mut Client,
    replacement: std::net::UdpSocket,
    timeout: Duration,
) -> std::net::UdpSocket {
    let new_local = replacement.local_addr().unwrap();
    let new_peer = replacement.peer_addr().unwrap();
    client.publish_spare_connection_id().unwrap();

    let deadline = Instant::now() + timeout;
    loop {
        match client.quic.migrate(new_local, new_peer) {
            Ok(_) => {
                client.quic.probe_path(new_local, new_peer).unwrap();
                client.quic.send_ack_eliciting().unwrap();
                break;
            }
            Err(quiche::Error::OutOfIdentifiers) if Instant::now() < deadline => {
                client.drive().unwrap();
            }
            Err(error) => panic!("cannot migrate QUIC peer path: {error}"),
        }
    }

    let previous = std::mem::replace(&mut client.socket, replacement);
    while Instant::now() < deadline {
        client.drive().unwrap();
        if client.quic.is_path_validated(new_local, new_peer) == Ok(true) {
            return previous;
        }
        assert!(
            !client.quic.is_closed(),
            "connection closed during peer path migration"
        );
    }
    panic!("migrated peer path did not validate within {timeout:?}");
}

fn spawn_post_validation_1200_blackhole_relay(
    target: SocketAddr,
) -> (
    SocketAddr,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
    std::sync::Arc<std::sync::atomic::AtomicBool>,
    std::thread::JoinHandle<()>,
) {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let relay = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    relay
        .set_read_timeout(Some(Duration::from_millis(25)))
        .unwrap();
    let relay_addr = relay.local_addr().unwrap();
    let dropped_probes = Arc::new(AtomicUsize::new(0));
    let dropped_flag = Arc::clone(&dropped_probes);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);
    let handle = std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        let mut client_addr: Option<SocketAddr> = None;
        while !stop_flag.load(Ordering::Relaxed) {
            let Ok((len, src)) = relay.recv_from(&mut buf) else {
                continue;
            };
            if src == target {
                let Some(peer) = client_addr else {
                    continue;
                };
                if len <= 1200 {
                    let _ = relay.send_to(&buf[..len], peer);
                } else {
                    dropped_flag.fetch_add(1, Ordering::AcqRel);
                }
            } else {
                client_addr = Some(src);
                if len <= 1200 {
                    let _ = relay.send_to(&buf[..len], target);
                }
            }
        }
    });
    (relay_addr, dropped_probes, stop, handle)
}

#[test]
fn dplpmtud_migrated_1200_byte_blackhole_path_aborts_ipv6_before_200() {
    use std::sync::atomic::Ordering;

    let dir = TempDir::new("h3-dplpmtud-migrated-1200-blackhole");
    let key = p256_key();
    let (cert_path, key_path) = write_pem(
        dir.path(),
        "server",
        &key,
        &self_signed(&key, Some("localhost")),
    );
    let mut config = server_config(cert_path, key_path, ephemeral_addr(), vec![]);
    config.listeners[0].auth.enabled = false;
    config.quic.discover_pmtu = true;
    config.quic.pmtud_max_probes = 2;
    config.quic.max_datagram_size = 1450;
    config.server.max_connections_per_ip = 32;
    config.ip_proxy.ipv4_pool = "192.0.2.0/24".into();
    config.ip_proxy.ipv6_pool = "fd00:97::/120".into();
    let server = spawn_server(config);
    let server_addr = server.addr();

    // Part 1: 8 concurrent connections establish over a strict 1200-byte relay, confirm initial
    // Path 0 rejects dual-stack CONNECT-IP once DPLPMTUD converges at 1200 bytes (`quic.pmtu() == Some(1200)`),
    // then migrate to a brand-new 4-tuple (second strict 1200-byte relay where server path has
    // pmtud == None and PathStats::pmtu == 1450), and request dual-stack CONNECT-IP -> 8/8 abort BEFORE 200.
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(move || {
                    let (relay_1, stop_1, thread_1) = spawn_1200_blackhole_relay(server_addr);
                    let (relay_2, stop_2, thread_2) = spawn_1200_blackhole_relay(server_addr);
                    let mut client =
                        Client::connect_anonymous_with_send_recv_mtu(relay_1, 1200, 1450).unwrap();
                    client.handshake(Duration::from_secs(5)).unwrap();
                    client.init_h3().unwrap();

                    let assert_aborts_before_200 = |client: &mut Client| {
                        let stream = client.send_connect_ip("connect-ip").unwrap();
                        let deadline = Instant::now() + Duration::from_secs(10);
                        let mut reset_code = None;
                        while Instant::now() < deadline && reset_code.is_none() {
                            loop {
                                match client.h3.as_mut().unwrap().poll(&mut client.quic) {
                                    Ok((id, quiche::h3::Event::Headers { list, .. }))
                                        if id == stream =>
                                    {
                                        panic!(
                                            "server must not send 200 headers on 1200-byte path: {list:?}"
                                        );
                                    }
                                    Ok((id, quiche::h3::Event::Reset(code))) if id == stream => {
                                        reset_code = Some(code);
                                        break;
                                    }
                                    Ok(_) => {}
                                    Err(quiche::h3::Error::Done) => break,
                                    Err(e) => panic!("HTTP/3 poll error: {e}"),
                                }
                            }
                            client.drive().unwrap();
                        }
                        assert_eq!(
                            reset_code,
                            Some(quiche::h3::WireErrorCode::ConnectError as u64),
                            "1200-byte path must abort dual-stack CONNECT-IP with ConnectError"
                        );
                    };

                    // First request on Path 0 converges server's native DPLPMTUD to 1200 bytes.
                    assert_aborts_before_200(&mut client);

                    let replacement = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                    replacement.connect(relay_2).unwrap();
                    replacement
                        .set_read_timeout(Some(Duration::from_millis(50)))
                        .unwrap();
                    let _old =
                        migrate_to_peer_socket(&mut client, replacement, Duration::from_secs(5));

                    // Migrated Path 1 lacks Pmtud and reports PathStats::pmtu == 1450, yet must
                    // still abort dual-stack CONNECT-IP BEFORE 200 via independent probe.
                    assert_aborts_before_200(&mut client);

                    stop_1.store(true, Ordering::Relaxed);
                    stop_2.store(true, Ordering::Relaxed);
                    thread_1.join().unwrap();
                    thread_2.join().unwrap();
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }
    });

    // Part 2: A live IPv6 CONNECT-IP tunnel established on a healthy 1450-byte initial path is
    // terminated with ConnectError once the connection migrates onto a 1200-byte blackhole path.
    let (relay_bh, dropped_probes, stop_bh, thread_bh) =
        spawn_post_validation_1200_blackhole_relay(server_addr);
    let mut live_client =
        Client::connect_anonymous_with_send_recv_mtu(server_addr, 1200, 1450).unwrap();
    live_client.handshake(Duration::from_secs(5)).unwrap();
    live_client.init_h3().unwrap();
    let live_stream = live_client.send_connect_ip("connect-ip").unwrap();
    assert_eq!(
        live_client
            .response_status(live_stream, Duration::from_secs(5))
            .unwrap(),
        200
    );
    let live_addrs = assigned_addresses(&mut live_client, live_stream);
    assert!(live_addrs.iter().any(|ip| matches!(ip, IpAddress::V6(_))));

    let bh_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    bh_sock.connect(relay_bh).unwrap();
    bh_sock
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let _old = migrate_to_peer_socket(&mut live_client, bh_sock, Duration::from_secs(5));

    let reset_deadline = Instant::now() + Duration::from_secs(10);
    let mut live_reset = None;
    while Instant::now() < reset_deadline && live_reset.is_none() {
        loop {
            match live_client.h3.as_mut().unwrap().poll(&mut live_client.quic) {
                Ok((id, quiche::h3::Event::Reset(code))) if id == live_stream => {
                    live_reset = Some(code);
                    break;
                }
                Ok(_) => {}
                Err(quiche::h3::Error::Done) => break,
                Err(e) => panic!("HTTP/3 poll error: {e}"),
            }
        }
        live_client.drive().unwrap();
    }
    stop_bh.store(true, Ordering::Relaxed);
    thread_bh.join().unwrap();
    assert!(
        dropped_probes.load(Ordering::Acquire) >= 2,
        "expected >= 2 dropped >1200-byte probes after path validation, got {}",
        dropped_probes.load(Ordering::Acquire)
    );
    assert_eq!(
        live_reset,
        Some(quiche::h3::WireErrorCode::ConnectError as u64),
        "live IPv6 tunnel migrating onto a 1200-byte blackhole path must abort with ConnectError"
    );

    // Part 3: IPv4-only CONNECT-IP after migrating onto a 1200-byte blackhole path still succeeds.
    let (relay_v4_1, stop_v4_1, thread_v4_1) = spawn_1200_blackhole_relay(server_addr);
    let (relay_v4_2, stop_v4_2, thread_v4_2) = spawn_1200_blackhole_relay(server_addr);
    let mut v4_client =
        Client::connect_anonymous_with_send_recv_mtu(relay_v4_1, 1200, 1450).unwrap();
    v4_client.handshake(Duration::from_secs(5)).unwrap();
    v4_client.init_h3().unwrap();
    // Converge Path 0 before strict 1200-byte migration.
    let v4_probe_stream = v4_client.send_connect_ip("connect-ip").unwrap();
    assert_eq!(
        v4_client.stream_reset(v4_probe_stream),
        quiche::h3::WireErrorCode::ConnectError as u64
    );
    let v4_replacement = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    v4_replacement.connect(relay_v4_2).unwrap();
    v4_replacement
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let _old_v4 = migrate_to_peer_socket(&mut v4_client, v4_replacement, Duration::from_secs(5));
    let v4_stream = v4_client
        .send_connect_ip_path("connect-ip", "/.well-known/masque/ip/0.0.0.0%2F0/*/", None)
        .unwrap();
    assert_eq!(
        v4_client
            .response_status(v4_stream, Duration::from_secs(5))
            .unwrap(),
        200
    );
    let v4_addrs = assigned_addresses(&mut v4_client, v4_stream);
    assert_eq!(v4_addrs.len(), 1);
    assert!(matches!(v4_addrs[0], IpAddress::V4(_)));
    stop_v4_1.store(true, Ordering::Relaxed);
    stop_v4_2.store(true, Ordering::Relaxed);
    thread_v4_1.join().unwrap();
    thread_v4_2.join().unwrap();
}

pub(super) fn spawn_1350_capped_relay(
    target: SocketAddr,
) -> (
    SocketAddr,
    std::sync::Arc<std::sync::atomic::AtomicUsize>,
    std::sync::Arc<std::sync::atomic::AtomicBool>,
    std::thread::JoinHandle<()>,
) {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let relay = UdpSocket::bind("127.0.0.1:0").unwrap();
    relay
        .set_read_timeout(Some(Duration::from_millis(25)))
        .unwrap();
    let relay_addr = relay.local_addr().unwrap();
    let dropped_over_1350 = Arc::new(AtomicUsize::new(0));
    let dropped_flag = Arc::clone(&dropped_over_1350);
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);
    let handle = std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        let mut client_addr: Option<SocketAddr> = None;
        while !stop_flag.load(Ordering::Relaxed) {
            let Ok((len, src)) = relay.recv_from(&mut buf) else {
                continue;
            };
            if src == target {
                let Some(peer) = client_addr else {
                    continue;
                };
                if len <= 1350 {
                    let _ = relay.send_to(&buf[..len], peer);
                } else {
                    dropped_flag.fetch_add(1, Ordering::AcqRel);
                }
            } else {
                client_addr = Some(src);
                if len <= 1350 {
                    let _ = relay.send_to(&buf[..len], target);
                }
            }
        }
    });
    (relay_addr, dropped_over_1350, stop, handle)
}

fn run_migrated_intermediate_mtu_burst(enable_io_uring: bool) {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    const WARMUP_CMD: u8 = 0x01;
    const BURST_CMD: u8 = 0x02;

    let echo = UdpSocket::bind("127.0.0.1:0").unwrap();
    echo.set_read_timeout(Some(Duration::from_millis(20)))
        .unwrap();
    let echo_addr = echo.local_addr().unwrap();
    let echo_stop = Arc::new(AtomicBool::new(false));
    let echo_stop_flag = Arc::clone(&echo_stop);
    let echo_thread = std::thread::spawn(move || {
        let mut buf = [0u8; 256];
        while !echo_stop_flag.load(Ordering::Relaxed) {
            let Ok((len, peer)) = echo.recv_from(&mut buf) else {
                continue;
            };
            if len == 0 {
                continue;
            }
            match buf[0] {
                WARMUP_CMD => {
                    let mut reply = [0x33u8; 1280];
                    reply[0] = WARMUP_CMD;
                    let _ = echo.send_to(&reply, peer);
                }
                BURST_CMD => {
                    // Blast 16 consecutive 688B UDP payloads (690B H3 DATAGRAMs) without sleeping;
                    // two coalesced frames would build a 1424B UDP packet exceeding 1350 B.
                    let mut reply = [0x44u8; 688];
                    reply[0] = BURST_CMD;
                    for seq in 0..16u8 {
                        reply[1] = seq;
                        let _ = echo.send_to(&reply, peer);
                    }
                }
                _ => {}
            }
        }
    });

    let dir = TempDir::new("h3-dplpmtud-migrated-burst");
    let key = p256_key();
    let (cert_path, key_path) = write_pem(
        dir.path(),
        "server",
        &key,
        &self_signed(&key, Some("localhost")),
    );
    let mut config = server_config(cert_path, key_path, ephemeral_addr(), vec![]);
    config.listeners[0].auth.enabled = false;
    config.quic.discover_pmtu = true;
    config.quic.pmtud_max_probes = 3;
    config.quic.max_datagram_size = 1450;
    config.quic.enable_io_uring = enable_io_uring;
    config.udp_proxy.enabled = true;
    config.udp_proxy.allow_targets = vec!["127.0.0.0/8".into()];
    config.udp_proxy.deny_targets.clear();
    config.ip_proxy.ipv4_pool = "192.0.2.0/24".into();
    config.ip_proxy.ipv6_pool = "fd00:95::/120".into();
    config.observability.listen_addr = Some(ephemeral_addr());
    let server = spawn_server_with_observability(config);

    let mut client =
        Client::connect_anonymous_with_send_recv_mtu(server.addr(), 1200, 1450).unwrap();
    client.handshake(Duration::from_secs(5)).unwrap();
    if enable_io_uring {
        let metrics = scrape_metrics(server.observability().unwrap());
        assert!(
            metric_total(&metrics, "masque_quic_io_uring_shards{") >= 1,
            "expected io_uring shard active:\n{metrics}"
        );
    }
    client.init_h3().unwrap();

    let ip_stream = client.send_connect_ip("connect-ip").unwrap();
    assert_eq!(
        client
            .response_status(ip_stream, Duration::from_secs(5))
            .unwrap(),
        200
    );
    let addrs = assigned_addresses(&mut client, ip_stream);
    assert!(addrs.iter().any(|ip| matches!(ip, IpAddress::V6(_))));

    let udp_path = format!("/.well-known/masque/udp/127.0.0.1/{}/", echo_addr.port());
    let udp_stream = client
        .send_connect_ip_path("connect-udp", &udp_path, None)
        .unwrap();
    assert_eq!(
        client
            .response_status(udp_stream, Duration::from_secs(5))
            .unwrap(),
        200
    );
    let udp_hdr = DatagramHeader::new(udp_stream).unwrap();

    // Migrate onto a strict 1350-byte UDP relay while max_datagram_size remains 1450 B.
    let (relay_addr, dropped_over_1350, stop_relay, relay_thread) =
        spawn_1350_capped_relay(server.addr());
    let replacement = UdpSocket::bind("127.0.0.1:0").unwrap();
    replacement.connect(relay_addr).unwrap();
    replacement
        .set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let _old = migrate_to_peer_socket(&mut client, replacement, Duration::from_secs(5));

    // A 1280B UDP echo reply (1282B H3 DATAGRAM) only passes drain_udp_responses once the migrated
    // path finishes independent probe verification and transitions from 1200B baseline to Verified.
    let mut verified_ready = false;
    let verify_deadline = Instant::now() + Duration::from_secs(5);
    let mut last_warmup = Instant::now() - Duration::from_millis(50);
    let mut dgram_buf = [0u8; 4096];
    while Instant::now() < verify_deadline && !verified_ready {
        if last_warmup.elapsed() >= Duration::from_millis(25) {
            client
                .quic
                .dgram_send(&udp_hdr.encode(&[WARMUP_CMD]))
                .unwrap();
            last_warmup = Instant::now();
        }
        client.drive().unwrap();
        while let Ok(n) = client.quic.dgram_recv(&mut dgram_buf) {
            if let Ok(decoded) = masque::datagram::decode_ref(&dgram_buf[..n])
                && decoded.stream_id == udp_stream
                && decoded.context_id == 0
                && decoded.payload.len() == 1280
                && decoded.payload[0] == WARMUP_CMD
            {
                verified_ready = true;
            }
        }
    }
    assert!(
        verified_ready,
        "migrated path did not reach Verified (1280B echo) within 5s (io_uring={enable_io_uring})"
    );

    // Trigger the 16-packet 688B burst over CONNECT-UDP and verify 16/16 arrive with zero >1350B UDP drops.
    client
        .quic
        .dgram_send(&udp_hdr.encode(&[BURST_CMD]))
        .unwrap();
    let mut seen = [false; 16];
    let burst_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < burst_deadline && !seen.iter().all(|&v| v) {
        client.drive().unwrap();
        loop {
            match client.h3.as_mut().unwrap().poll(&mut client.quic) {
                Ok((id, quiche::h3::Event::Reset(code))) if id == ip_stream => {
                    panic!("IPv6 CONNECT-IP stream unexpectedly reset after verification: {code}");
                }
                Ok(_) => {}
                Err(quiche::h3::Error::Done) => break,
                Err(e) => panic!("HTTP/3 poll error: {e}"),
            }
        }
        while let Ok(n) = client.quic.dgram_recv(&mut dgram_buf) {
            if let Ok(decoded) = masque::datagram::decode_ref(&dgram_buf[..n])
                && decoded.stream_id == udp_stream
                && decoded.context_id == 0
                && decoded.payload.len() == 688
                && decoded.payload[0] == BURST_CMD
            {
                let seq = usize::from(decoded.payload[1]);
                if seq < 16 {
                    seen[seq] = true;
                }
            }
        }
    }

    stop_relay.store(true, Ordering::Relaxed);
    relay_thread.join().unwrap();
    echo_stop.store(true, Ordering::Relaxed);
    echo_thread.join().unwrap();

    assert_eq!(
        dropped_over_1350.load(Ordering::Acquire),
        0,
        "server emitted >1350B UDP packets on migrated 1350B path (io_uring={enable_io_uring})"
    );
    assert!(
        seen.iter().all(|&v| v),
        "expected 16/16 688B burst datagrams on 1350B migrated path (io_uring={enable_io_uring}), got {seen:?}"
    );
}

#[test]
fn dplpmtud_migrated_intermediate_mtu_burst_avoids_coalescing_overflow() {
    run_migrated_intermediate_mtu_burst(false);
    #[cfg(target_os = "linux")]
    run_migrated_intermediate_mtu_burst(true);
}
