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
    allowed_sock.set_nonblocking(true).unwrap();
    blocked_sock.set_nonblocking(true).unwrap();
    let allowed_port = allowed_sock.local_addr().unwrap().port();
    let blocked_port = blocked_sock.local_addr().unwrap().port();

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
            &build_ipv6_packet(source, allowed_ip, 58, &[128, 0, 0, 0, 0, 0, 0, 1]),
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
        allowed_sock.send_to(b"scoped-reply", target_peer).unwrap();

        let reply_deadline = Instant::now() + Duration::from_secs(3);
        let mut dgram_buf = [0u8; 4096];
        let mut body_buf = [0u8; 4096];
        let mut decoder = CapsuleDecoder::new();
        let mut got_reply = false;
        while !got_reply && Instant::now() < reply_deadline {
            client.drive().unwrap();
            let mut inspect_pkt = |inner: &[u8]| {
                if inner.len() > 48 && (inner[0] >> 4) == 6 {
                    let src = Ipv6Addr::from(<[u8; 16]>::try_from(&inner[8..24]).unwrap());
                    assert_ne!(
                        src, blocked_ip,
                        "out-of-scope ingress leaked (native={native})"
                    );
                    if src == allowed_ip && inner[6] == 17 && &inner[48..] == b"scoped-reply" {
                        got_reply = true;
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
            got_reply,
            "allowed scoped echo reply was not received (native={native})"
        );
    }
}
