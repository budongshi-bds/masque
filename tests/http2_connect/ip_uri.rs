//! URI scope checks must precede setup but follow the authentication boundary.
use super::*;

fn ip_request(path: &str, protocol: &'static str) -> Request<()> {
    let mut request = connect_ip_request(protocol);
    *request.uri_mut() = format!("https://localhost{path}").parse().unwrap();
    request
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn strict_ip_query_matching_preserves_udp_path_only_matching() {
    let files = TestFiles::new();
    let target = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut config = http2_config(&files);
    config.ip_proxy.enabled = true;
    config.ip_proxy.uri_template = "/vpn{?target,ipproto}".into();
    let (addr, server_task) = spawn_http2_config(config).await;
    let (mut client, driver) = connect_h2(addr).await;
    let mut request = Request::builder()
        .method(Method::CONNECT)
        .uri(format!(
            "https://localhost/.well-known/masque/udp/127.0.0.1/{}/?unchanged=query",
            target.local_addr().unwrap().port()
        ))
        .header("capsule-protocol", "?1")
        .body(())
        .unwrap();
    request
        .extensions_mut()
        .insert(h2::ext::Protocol::from_static("connect-udp"));
    let (response, mut body) = client.send_request(request, false).unwrap();
    assert_eq!(response.await.unwrap().status(), StatusCode::OK);
    body.send_reset(h2::Reason::CANCEL);
    server_task.abort();
    driver.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn standard_ip_uri_rejects_malformed_and_unsupported_scopes_before_setup() {
    let files = TestFiles::new();
    let mut config = http2_config(&files);
    config.ip_proxy.enabled = true;
    // Exactly one dynamic IPv4 lease, so rejected requests would exhaust it
    // if they accidentally reached tunnel allocation.
    config.ip_proxy.ipv4_pool = "192.0.2.0/30".into();
    config.ip_proxy.ipv6_pool.clear();
    let (addr, server_task) = spawn_http2_config(config).await;
    let (mut client, driver) = connect_h2(addr).await;
    for (path, status) in [
        ("/", 400),
        ("/.well-known/masque/ip/", 400),
        ("/.well-known/masque/ip/*/", 400),
        ("/.well-known/masque/ip/*/*/extra", 400),
        ("/.well-known/masque/ip//*/", 400),
        ("/.well-known/masque/ip/*/256/", 400),
        ("/.well-known/masque/ip/192.0.2.1%2F24/*/", 400),
        ("/.well-known/masque/ip/%XX/*/", 400),
        ("/.well-known/masque/ip/*/*/?target=192.0.2.1", 400),
        ("/.well-known/masque/ip/example.invalid/*/", 501),
        ("/.well-known/masque/ip/*/0/", 501),
        ("/.well-known/masque/ip/127.0.0.1/*/", 403),
        ("/.well-known/masque/ip/10.0.0.0%2F8/*/", 403),
        ("/.well-known/masque/ip/%3A%3Affff%3A127.0.0.1/*/", 403),
        ("/.well-known/masque/ip/2001%3Adb8%3A%3A1/*/", 503),
    ] {
        let (response, _) = client
            .send_request(ip_request(path, "connect-ip"), false)
            .unwrap();
        let response = response.await.unwrap();
        assert_eq!(response.status().as_u16(), status, "{path}");
        assert!(response.headers().get("capsule-protocol").is_none());
        assert!(response.headers().get("proxy-status").is_none());
        assert!(response.headers().get("server").is_none());
    }
    // The single IPv4 pool lease must still be unconsumed after all rejections.
    let (response, _request_body) = client
        .send_request(
            ip_request("/.well-known/masque/ip/192.0.2.1/17/", "connect-ip"),
            false,
        )
        .unwrap();
    let response = response.await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let (frames, _body) = read_connect_ip_setup(response).await;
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
    server_task.abort();
    driver.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn standard_ip_query_template_is_matched_on_both_path_and_query() {
    let files = TestFiles::new();
    let mut config = http2_config(&files);
    config.ip_proxy.enabled = true;
    config.ip_proxy.uri_template = "/vpn{?target,ipproto}".into();
    let (addr, server_task) = spawn_http2_config(config).await;
    let (mut client, driver) = connect_h2(addr).await;
    for (path, status) in [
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
        let (response, mut body) = client
            .send_request(ip_request(path, "connect-ip"), false)
            .unwrap();
        assert_eq!(response.await.unwrap().status().as_u16(), status, "{path}");
        body.send_reset(h2::Reason::CANCEL);
    }
    // Legacy Extended CONNECT keeps its arbitrary path; cf-connect-proto
    // authority-only compatibility remains covered by the existing suite.
    let (response, _) = client
        .send_request(ip_request("/", "cf-connect-ip"), false)
        .unwrap();
    assert_eq!(response.await.unwrap().status(), StatusCode::OK);
    server_task.abort();
    driver.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scoped_connect_ip_advertises_policy_intersected_routes_and_single_family_leases() {
    let files = TestFiles::new();
    let mut config = http2_config(&files);
    config.ip_proxy.enabled = true;
    let (addr, server_task) = spawn_http2_config(config).await;
    let (mut client, driver) = connect_h2(addr).await;

    // 0.0.0.0/0 scopes to IPv4 only, leasing only IPv4 and subtracting default deny holes.
    let (response, mut body_v4) = client
        .send_request(
            ip_request("/.well-known/masque/ip/0.0.0.0%2F0/*/", "connect-ip"),
            false,
        )
        .unwrap();
    let (frames_v4, _) = read_connect_ip_setup(response.await.unwrap()).await;
    match &frames_v4[0] {
        CapsuleFrame::AddressAssign(addrs) => {
            assert!(addrs.iter().all(|a| matches!(a.ip, IpAddress::V4(_))));
            assert!(!addrs.is_empty());
        }
        other => panic!("expected ADDRESS_ASSIGN, got {other:?}"),
    }
    match &frames_v4[1] {
        CapsuleFrame::RouteAdvertisement(routes) => {
            assert!(routes.len() > 1);
            assert!(
                routes
                    .iter()
                    .all(|r| matches!(r.start, IpAddress::V4(_)) && r.ip_protocol == 0)
            );
            let loopback: std::net::Ipv4Addr = "127.0.0.1".parse().unwrap();
            assert!(!routes.iter().any(|r| {
                matches!((&r.start, &r.end), (IpAddress::V4(s), IpAddress::V4(e)) if *s <= loopback && loopback <= *e)
            }));
        }
        other => panic!("expected ROUTE_ADVERTISEMENT, got {other:?}"),
    }
    body_v4.send_reset(h2::Reason::CANCEL);

    // 2001:db8::/32 with protocol 6 leases only IPv6 and sets ip_protocol=6.
    let (response, mut body_v6) = client
        .send_request(
            ip_request(
                "/.well-known/masque/ip/2001%3Adb8%3A%3A%2F32/6/",
                "connect-ip",
            ),
            false,
        )
        .unwrap();
    let (frames_v6, _) = read_connect_ip_setup(response.await.unwrap()).await;
    match &frames_v6[0] {
        CapsuleFrame::AddressAssign(addrs) => {
            assert!(addrs.iter().all(|a| matches!(a.ip, IpAddress::V6(_))));
            assert!(!addrs.is_empty());
        }
        other => panic!("expected ADDRESS_ASSIGN, got {other:?}"),
    }
    assert_eq!(
        frames_v6[1],
        CapsuleFrame::RouteAdvertisement(vec![masque::capsule::IpAddressRange {
            start: IpAddress::V6("2001:db8::".parse().unwrap()),
            end: IpAddress::V6("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap()),
            ip_protocol: 6,
        }])
    );
    body_v6.send_reset(h2::Reason::CANCEL);
    server_task.abort();
    driver.abort();
}

fn non_adjacent_v4_cidrs(count: usize) -> Vec<String> {
    (0..count)
        .map(|i| {
            let ip = std::net::Ipv4Addr::from(0xc612_0000u32 + (i as u32) * 2);
            format!("{ip}/32")
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scoped_connect_ip_rejects_disjoint_lease_family_and_over_256_routes_without_leasing() {
    // 1. Disjoint lease family (IPv4-only pool) vs IPv6-only allow_targets on /*/17/ -> 503,
    // without consuming the sole /30 IPv4 lease.
    {
        let files = TestFiles::new();
        let mut config = http2_config(&files);
        config.ip_proxy.enabled = true;
        config.ip_proxy.ipv4_pool = "192.0.2.0/30".into();
        config.ip_proxy.ipv6_pool.clear();
        config.ip_proxy.allow_targets = vec!["2001:db8::/48".into()];
        let (addr, server_task) = spawn_http2_config(config).await;
        let (mut client, driver) = connect_h2(addr).await;

        let (response, _) = client
            .send_request(
                ip_request("/.well-known/masque/ip/*/17/", "connect-ip"),
                false,
            )
            .unwrap();
        assert_eq!(
            response.await.unwrap().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );

        // The single-IPv4 lease remained intact and is still usable by an unscoped request.
        let (ok_resp, mut ok_body) = client
            .send_request(
                ip_request("/.well-known/masque/ip/*/*/", "connect-ip"),
                false,
            )
            .unwrap();
        let ok_resp = ok_resp.await.unwrap();
        assert_eq!(ok_resp.status(), StatusCode::OK);
        let (frames, _) = read_connect_ip_setup(ok_resp).await;
        assert!(matches!(
            frames.first(),
            Some(CapsuleFrame::AddressAssign(_))
        ));
        ok_body.send_reset(h2::Reason::CANCEL);
        server_task.abort();
        driver.abort();
    }

    // 2. Boundary checks for 255, 256, and 257 advertised routes (plus 256 IPv4 + 1 IPv6 = 257).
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
        let files = TestFiles::new();
        let mut config = http2_config(&files);
        config.ip_proxy.enabled = true;
        config.ip_proxy.ipv4_pool = "192.0.2.0/30".into();
        if !dual_pool {
            config.ip_proxy.ipv6_pool.clear();
        }
        config.ip_proxy.allow_targets = allow_targets;
        let (addr, server_task) = spawn_http2_config(config).await;
        let (mut client, driver) = connect_h2(addr).await;

        let (response, mut body) = client
            .send_request(
                ip_request("/.well-known/masque/ip/*/17/", "connect-ip"),
                false,
            )
            .unwrap();
        let response = response.await.unwrap();
        if let Some(expected_count) = expected_routes {
            assert_eq!(response.status(), StatusCode::OK);
            let (frames, _) = read_connect_ip_setup(response).await;
            match &frames[1] {
                CapsuleFrame::RouteAdvertisement(routes) => {
                    assert_eq!(routes.len(), expected_count);
                    assert!(routes.iter().all(|r| r.ip_protocol == 17));
                }
                other => panic!("expected ROUTE_ADVERTISEMENT, got {other:?}"),
            }
            body.send_reset(h2::Reason::CANCEL);
        } else {
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            // Verify zero lease consumption after 503.
            let (unscoped_resp, mut unscoped_body) = client
                .send_request(
                    ip_request("/.well-known/masque/ip/*/*/", "connect-ip"),
                    false,
                )
                .unwrap();
            assert_eq!(unscoped_resp.await.unwrap().status(), StatusCode::OK);
            unscoped_body.send_reset(h2::Reason::CANCEL);
        }
        server_task.abort();
        driver.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ip_uri_validation_does_not_create_an_unauthenticated_stealth_oracle() {
    let files = TestFiles::new();
    let mut config = http2_config(&files);
    config.ip_proxy.enabled = true;
    config.listeners[0].auth.enabled = true;
    config.listeners[0].auth.mode = AuthMode::Basic;
    config.listeners[0].auth.stealth = true;
    config.listeners[0].auth.users = vec![BasicUser {
        username: "alice".into(),
        password_hash: masque::auth::hash_password(b"alice-secret").unwrap(),
        ..BasicUser::default()
    }];
    let (addr, server_task) = spawn_http2_config(config).await;
    let (mut client, driver) = connect_h2(addr).await;
    let wrong = format!("Basic {}", STANDARD.encode("alice:wrong"));
    let valid = format!("Basic {}", STANDARD.encode("alice:alice-secret"));
    for credential in [None, Some(&wrong)] {
        for path in [
            "/",
            "/.well-known/masque/ip/*/*/",
            "/.well-known/masque/ip/192.0.2.1/17/",
            "/.well-known/masque/ip/127.0.0.1/*/",
            "/.well-known/masque/ip/example.invalid/*/",
        ] {
            let mut request = ip_request(path, "connect-ip");
            if let Some(credential) = credential {
                request
                    .headers_mut()
                    .insert("proxy-authorization", credential.parse().unwrap());
            }
            let (response, _) = client.send_request(request, false).unwrap();
            let response = response.await.unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
            assert!(response.headers().get("proxy-authenticate").is_none());
            assert!(response.headers().get("capsule-protocol").is_none());
            assert!(response.headers().get("proxy-status").is_none());
        }
    }
    for name in ["authorization", "proxy-authorization"] {
        for (path, status) in [
            ("/", 400),
            ("/.well-known/masque/ip/example.invalid/*/", 501),
            ("/.well-known/masque/ip/*/0/", 501),
            ("/.well-known/masque/ip/127.0.0.1/*/", 403),
            ("/.well-known/masque/ip/*/17/", 200),
            ("/.well-known/masque/ip/*/*/", 200),
        ] {
            let mut request = ip_request(path, "connect-ip");
            request.headers_mut().insert(name, valid.parse().unwrap());
            let (response, mut body) = client.send_request(request, false).unwrap();
            let response = response.await.unwrap();
            assert_eq!(response.status().as_u16(), status, "{name} {path}");
            if status == 200 {
                let (frames, _response_body) = read_connect_ip_setup(response).await;
                assert!(matches!(
                    frames.first(),
                    Some(CapsuleFrame::AddressAssign(_))
                ));
            }
            body.send_reset(h2::Reason::CANCEL);
        }
    }
    for (protocol, path, extra_header, credential) in [
        (
            "connect-ip",
            "/.well-known/masque/ip/*/*/",
            None,
            wrong.as_str(),
        ),
        (
            "connect-ip",
            "/.well-known/masque/ip/*/*/",
            Some("authorization"),
            valid.as_str(),
        ),
        (
            "connect-ip",
            "/.well-known/masque/ip/*/*/",
            Some("proxy-authorization"),
            valid.as_str(),
        ),
        ("cf-connect-ip", "/", None, valid.as_str()),
        ("connect-udp", "/", None, valid.as_str()),
    ] {
        let mut request = ip_request(path, protocol);
        request
            .headers_mut()
            .insert("authorization", credential.parse().unwrap());
        if let Some(name) = extra_header {
            request.headers_mut().append(name, valid.parse().unwrap());
        }
        let (response, _) = client.send_request(request, false).unwrap();
        let response = response.await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{protocol}");
        assert!(response.headers().get("www-authenticate").is_none());
        assert!(response.headers().get("proxy-authenticate").is_none());
        assert!(response.into_body().data().await.is_none());
    }
    server_task.abort();
    driver.abort();
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires an isolated Linux network namespace and TUN"]
async fn scoped_connect_ip_enforces_target_protocol_and_ingress_over_tun() {
    use std::net::Ipv6Addr;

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

    fn encode_capsule(packet: &[u8]) -> Bytes {
        let mut payload = vec![0];
        payload.extend_from_slice(packet);
        let mut wire = Vec::new();
        encoder::encode(&CapsuleFrame::Datagram(payload), &mut wire);
        Bytes::from(wire)
    }

    assert_eq!(
        std::env::var("MASQUE_TEST_NETNS").as_deref(),
        Ok("1"),
        "run inside an isolated Linux network namespace"
    );
    let files = TestFiles::new();
    let mut config = http2_config(&files);
    config.ip_proxy.enabled = true;
    config.ip_proxy.require_tun = true;
    config.ip_proxy.tun_offload = std::env::var("MASQUE_IP_TEST_TUN_OFFLOAD").as_deref() == Ok("1");
    let (server_addr, server_task) = spawn_http2_config(config).await;

    let allowed_ip: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let blocked_ip: Ipv6Addr = "2001:db8::2".parse().unwrap();
    let allowed_sock = UdpSocket::bind((allowed_ip, 0)).await.unwrap();
    let blocked_sock = UdpSocket::bind((blocked_ip, 0)).await.unwrap();
    let allowed_tcp = tokio::net::TcpListener::bind((allowed_ip, 0))
        .await
        .unwrap();
    let allowed_port = allowed_sock.local_addr().unwrap().port();
    let blocked_port = blocked_sock.local_addr().unwrap().port();
    let tcp_port = allowed_tcp.local_addr().unwrap().port();

    fn build_ipv6_tcp_syn(src: Ipv6Addr, dst: Ipv6Addr, sport: u16, dport: u16) -> Vec<u8> {
        let mut tcp = vec![0u8; 20];
        tcp[..2].copy_from_slice(&sport.to_be_bytes());
        tcp[2..4].copy_from_slice(&dport.to_be_bytes());
        tcp[12] = 0x50; // data offset 5 (20 bytes)
        tcp[13] = 0x02; // SYN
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
        icmp[0] = 128; // Echo Request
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

    let (mut client, driver) = connect_h2(server_addr).await;
    let (response, mut request_body) = client
        .send_request(
            ip_request("/.well-known/masque/ip/2001%3Adb8%3A%3A1/17/", "connect-ip"),
            false,
        )
        .unwrap();
    let (frames, mut response_body) = read_connect_ip_setup(response.await.unwrap()).await;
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

    // 1. Out-of-scope destination IP must be dropped before TUN.
    request_body
        .send_data(
            encode_capsule(&build_ipv6_udp(
                source,
                blocked_ip,
                client_port,
                blocked_port,
                b"blocked-target",
            )),
            false,
        )
        .unwrap();

    // 2. Out-of-scope protocol (TCP = 6) to allowed target must be dropped.
    request_body
        .send_data(
            encode_capsule(&build_ipv6_tcp_syn(
                source,
                allowed_ip,
                client_port,
                tcp_port,
            )),
            false,
        )
        .unwrap();

    // 3. RFC 9484 §4.6 / §4.7.3: ICMPv6 (proto 58) is permitted even under ipproto=17.
    request_body
        .send_data(
            encode_capsule(&build_ipv6_icmpv6_echo(source, allowed_ip, 0x1234, 1)),
            false,
        )
        .unwrap();

    // 4. Non-initial IPv6 fragment on an ipproto-scoped tunnel must fail closed.
    let mut non_initial = vec![0; 16];
    non_initial[0] = 17;
    non_initial[2..4].copy_from_slice(&8u16.to_be_bytes());
    request_body
        .send_data(
            encode_capsule(&build_ipv6_packet(source, allowed_ip, 44, &non_initial)),
            false,
        )
        .unwrap();

    // 4. Out-of-scope ingress packet from blocked_ip -> client lease must be filtered.
    blocked_sock
        .send_to(b"unsolicited-ingress", (source, client_port))
        .await
        .unwrap();

    // 5. Allowed scoped packet succeeds and echoes back.
    request_body
        .send_data(
            encode_capsule(&build_ipv6_udp(
                source,
                allowed_ip,
                client_port,
                allowed_port,
                b"scoped-hello",
            )),
            false,
        )
        .unwrap();

    let mut recv_buf = [0u8; 64];
    let (n, peer) = tokio::time::timeout(
        Duration::from_secs(3),
        allowed_sock.recv_from(&mut recv_buf),
    )
    .await
    .expect("allowed scoped UDP packet did not reach target")
    .unwrap();
    assert_eq!(&recv_buf[..n], b"scoped-hello");
    assert_eq!(peer.ip(), source);
    allowed_sock.send_to(b"scoped-reply", peer).await.unwrap();

    let mut blocked_buf = [0u8; 64];
    assert!(
        tokio::time::timeout(
            Duration::from_millis(150),
            blocked_sock.recv_from(&mut blocked_buf)
        )
        .await
        .is_err(),
        "out-of-scope target received a packet"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(150), allowed_tcp.accept())
            .await
            .is_err(),
        "out-of-scope TCP SYN reached allowed target"
    );

    let mut decoder = CapsuleDecoder::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut got_udp_reply = false;
    let mut got_icmp_reply = false;
    while (!got_udp_reply || !got_icmp_reply) && tokio::time::Instant::now() < deadline {
        let data = tokio::time::timeout(Duration::from_secs(2), response_body.data())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        response_body
            .flow_control()
            .release_capacity(data.len())
            .unwrap();
        for frame in decoder.decode(&data).unwrap() {
            if let CapsuleFrame::Datagram(pkt) = frame
                && pkt.len() > 48
                && pkt[0] == 0
                && (pkt[1] >> 4) == 6
            {
                let inner = &pkt[1..];
                let src = Ipv6Addr::from(<[u8; 16]>::try_from(&inner[8..24]).unwrap());
                assert_ne!(src, blocked_ip, "out-of-scope ingress leaked to H2 client");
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
        }
    }
    assert!(got_udp_reply, "allowed scoped UDP reply was not received");
    assert!(
        got_icmp_reply,
        "allowed scoped ICMPv6 Echo reply was not received"
    );
    request_body.send_reset(h2::Reason::CANCEL);
    driver.abort();
    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connect_ip_oversized_egress_returns_rate_limited_icmp_ptb_on_both_capsule_modes() {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn make_v4_udp(src: Ipv4Addr, dst: Ipv4Addr, df: bool, total_len: usize) -> Vec<u8> {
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

    let files = TestFiles::new();
    let mut config = http2_config(&files);
    config.ip_proxy.enabled = true;
    config.observability.listen_addr = Some("127.0.0.1:0".parse().unwrap());
    let v4_net: ipnet::Ipv4Net = config.ip_proxy.ipv4_pool.parse().unwrap();
    let v6_net: ipnet::Ipv6Net = config.ip_proxy.ipv6_pool.parse().unwrap();
    let gw_v4 = Ipv4Addr::from(u32::from(v4_net.network()) | 1);
    let gw_v6 = Ipv6Addr::from(u128::from(v6_net.network()) | 1);

    let mut server = Server::bind(config).await.unwrap();
    let addr = server.listen_addrs()[0];
    let metrics_addr = server.observability_addr().unwrap();
    let server_task = tokio::spawn(async move { server.run().await.unwrap() });
    let (mut client, driver) = connect_h2(addr).await;

    for context_free in [false, true] {
        let request = if context_free {
            legacy_h2_connect_ip_request()
        } else {
            ip_request("/.well-known/masque/ip/*/*/", "connect-ip")
        };
        let (response, mut request_body) = client.send_request(request, false).unwrap();
        let (setup, mut response_body) = read_connect_ip_setup(response.await.unwrap()).await;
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

        let encode_packet = |packet: &[u8]| {
            let mut wire = Vec::new();
            let mut payload = Vec::new();
            if !context_free {
                payload.push(0);
            }
            payload.extend_from_slice(packet);
            encoder::encode(&CapsuleFrame::Datagram(payload), &mut wire);
            Bytes::from(wire)
        };

        let remote_v4 = Ipv4Addr::new(198, 51, 100, 10);
        let remote_v6: Ipv6Addr = "2001:db8::10".parse().unwrap();

        // Negative oversized cases must never emit PTB or count as valid oversized traffic:
        // spoofed source, policy-denied destination, IPv4 DF=0, ICMPv4 error, ICMPv6 error.
        let mut icmp4_err = vec![0u8; 1300];
        icmp4_err[0] = 3;
        let mut icmp4_err_pkt = make_v4_udp(client_v4, remote_v4, true, 1320);
        icmp4_err_pkt[9] = 1;
        icmp4_err_pkt[20..].copy_from_slice(&icmp4_err);

        let mut icmp6_err_pkt = make_v6_udp(client_v6, remote_v6, 1320);
        icmp6_err_pkt[6] = 58;
        icmp6_err_pkt[40] = 2;

        for bad in [
            make_v4_udp(Ipv4Addr::new(198, 51, 100, 99), remote_v4, true, 1320),
            make_v4_udp(client_v4, Ipv4Addr::new(127, 0, 0, 1), true, 1320),
            make_v6_udp(client_v6, "::1".parse().unwrap(), 1320),
            make_v4_udp(client_v4, remote_v4, false, 1320),
            icmp4_err_pkt,
            icmp6_err_pkt,
        ] {
            request_body.send_data(encode_packet(&bad), false).unwrap();
        }

        // Send 1 valid IPv4 (DF=1), 1 valid IPv6, and 10 more valid IPv4 (DF=1) packets
        // -> burst token bucket caps replies at 8.
        let valid_v4 = make_v4_udp(client_v4, remote_v4, true, 1320);
        let valid_v6 = make_v6_udp(client_v6, remote_v6, 1320);
        request_body
            .send_data(encode_packet(&valid_v4), false)
            .unwrap();
        request_body
            .send_data(encode_packet(&valid_v6), false)
            .unwrap();
        for _ in 0..10 {
            request_body
                .send_data(encode_packet(&valid_v4), false)
                .unwrap();
        }

        let mut decoder = CapsuleDecoder::new();
        let mut ptbs = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            let timeout = if ptbs.len() >= 8 {
                Duration::from_millis(120)
            } else {
                Duration::from_secs(2)
            };
            let Ok(Some(Ok(chunk))) = tokio::time::timeout(timeout, response_body.data()).await
            else {
                break;
            };
            response_body
                .flow_control()
                .release_capacity(chunk.len())
                .unwrap();
            for frame in decoder.decode(&chunk).unwrap() {
                if let CapsuleFrame::Datagram(raw) = frame {
                    let pkt = if context_free {
                        raw.as_slice()
                    } else if raw.first() == Some(&0) {
                        &raw[1..]
                    } else {
                        continue;
                    };
                    ptbs.push(pkt.to_vec());
                }
            }
        }
        assert_eq!(ptbs.len(), 8, "context_free={context_free}");

        let ptb4 = ptbs
            .iter()
            .find(|p| (p[0] >> 4) == 4)
            .expect("missing ICMPv4 Frag Needed");
        assert_eq!(masque::icmp::internet_checksum(&[&ptb4[..20]]), 0);
        assert_eq!(masque::icmp::internet_checksum(&[&ptb4[20..]]), 0);
        assert_eq!(ptb4[20], masque::icmp::ICMPV4_TYPE_DEST_UNREACHABLE);
        assert_eq!(ptb4[21], masque::icmp::ICMPV4_CODE_FRAG_NEEDED);
        assert_eq!(u16::from_be_bytes([ptb4[26], ptb4[27]]), 1280);
        let emb4 = masque::ip_packet::parse_icmp_error_embedded(ptb4).unwrap();
        assert_eq!(emb4.info.src, IpAddr::V4(client_v4));
        assert_eq!(emb4.info.dst, IpAddr::V4(remote_v4));
        assert_eq!(ptb4[12..16], gw_v4.octets());

        let ptb6 = ptbs
            .iter()
            .find(|p| (p[0] >> 4) == 6)
            .expect("missing ICMPv6 PTB");
        let upper_len = ((ptb6.len() - 40) as u32).to_be_bytes();
        assert_eq!(
            masque::icmp::internet_checksum(&[
                &ptb6[8..40],
                &upper_len,
                &[0, 0, 0, 58],
                &ptb6[40..]
            ]),
            0
        );
        assert_eq!(ptb6[40], masque::icmp::ICMPV6_TYPE_PACKET_TOO_BIG);
        assert_eq!(
            u32::from_be_bytes([ptb6[44], ptb6[45], ptb6[46], ptb6[47]]),
            1280
        );
        let emb6 = masque::ip_packet::parse_icmp_error_embedded(ptb6).unwrap();
        assert_eq!(emb6.info.src, IpAddr::V6(client_v6));
        assert_eq!(emb6.info.dst, IpAddr::V6(remote_v6));
        assert_eq!(ptb6[8..24], gw_v6.octets());

        request_body.send_reset(h2::Reason::CANCEL);
    }

    let rendered = support::scrape_metrics(metrics_addr);
    assert!(
        rendered.contains("reason=\"ip_tun_oversize\"} 30\n"),
        "expected 30 counted valid oversized egress packets:\n{rendered}"
    );
    assert!(
        rendered.contains("masque_ip_icmp_ptb_sent_total")
            && rendered.contains("direction=\"to_client\"} 16\n"),
        "expected 16 PTBs sent across both capsule modes:\n{rendered}"
    );

    driver.abort();
    server_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connect_ip_final_oversized_frame_with_end_stream_delivers_ptb_before_response_fin() {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn make_v4_udp(src: Ipv4Addr, dst: Ipv4Addr, total_len: usize) -> Vec<u8> {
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

    let files = TestFiles::new();
    let mut config = http2_config(&files);
    config.ip_proxy.enabled = true;
    config.ip_proxy.tun_mtu = 1280;
    config.http2.max_datagram_size = 65_527;
    config.observability.listen_addr = Some("127.0.0.1:0".parse().unwrap());
    let gw_v4: Ipv4Addr = {
        let net: ipnet::Ipv4Net = config.ip_proxy.ipv4_pool.parse().unwrap();
        Ipv4Addr::from(u32::from(net.network()) | 1)
    };
    let gw_v6: Ipv6Addr = {
        let net: ipnet::Ipv6Net = config.ip_proxy.ipv6_pool.parse().unwrap();
        Ipv6Addr::from(u128::from(net.network()) | 1)
    };
    let mut server = Server::bind(config).await.unwrap();
    let addr = server.listen_addrs()[0];
    let metrics_addr = server.observability_addr().unwrap();
    let server_task = tokio::spawn(async move { server.run().await.unwrap() });
    let (mut client, driver) = connect_h2(addr).await;

    for (protocol, context_free) in [("connect-ip", false), ("cf-connect-ip", true)] {
        let req = if context_free {
            legacy_h2_connect_ip_request()
        } else {
            ip_request("/.well-known/masque/ip/*/*/", protocol)
        };
        let (response, mut request_body) = client.send_request(req, false).unwrap();
        let (frames, mut response_body) = read_connect_ip_setup(response.await.unwrap()).await;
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

        let encode_packet = |pkt: &[u8]| -> Bytes {
            let mut out = Vec::new();
            let payload = if context_free {
                pkt.to_vec()
            } else {
                [&[0u8][..], pkt].concat()
            };
            encoder::encode(&CapsuleFrame::Datagram(payload), &mut out);
            Bytes::from(out)
        };

        // Case A: Single final DATA frame with END_STREAM = true carries an
        // oversized IPv4 packet; response must deliver PTB before FIN.
        let oversized_v4 = make_v4_udp(client_v4, Ipv4Addr::new(198, 51, 100, 30), 1350);
        request_body
            .send_data(encode_packet(&oversized_v4), true)
            .unwrap();

        let mut decoder = CapsuleDecoder::new();
        let mut ptbs = Vec::new();
        loop {
            match tokio::time::timeout(Duration::from_secs(3), response_body.data())
                .await
                .expect("timed out waiting for FIN after PTB")
            {
                Some(Ok(chunk)) => {
                    response_body
                        .flow_control()
                        .release_capacity(chunk.len())
                        .unwrap();
                    for frame in decoder.decode(&chunk).unwrap() {
                        if let CapsuleFrame::Datagram(raw) = frame {
                            let pkt = if context_free {
                                raw.as_slice()
                            } else if raw.first() == Some(&0) {
                                &raw[1..]
                            } else {
                                continue;
                            };
                            ptbs.push(pkt.to_vec());
                        }
                    }
                }
                Some(Err(err)) => panic!("unexpected H2 stream error on END_STREAM PTB: {err}"),
                None => break,
            }
        }
        assert_eq!(ptbs.len(), 1, "expected PTB before response END_STREAM");
        assert_eq!(ptbs[0][12..16], gw_v4.octets());
        assert_eq!(u16::from_be_bytes([ptbs[0][26], ptbs[0][27]]), 1280);
        assert_eq!(masque::icmp::internet_checksum(&[&ptbs[0][..20]]), 0);
        assert_eq!(masque::icmp::internet_checksum(&[&ptbs[0][20..]]), 0);

        // Case B: Final DATA frame with END_STREAM = true carries BOTH an
        // oversized IPv6 packet and an ADDRESS_REQUEST control capsule; BOTH
        // replies must arrive before response END_STREAM.
        let req2 = if context_free {
            legacy_h2_connect_ip_request()
        } else {
            ip_request("/.well-known/masque/ip/*/*/", protocol)
        };
        let (response2, mut request_body2) = client.send_request(req2, false).unwrap();
        let (frames2, mut response_body2) = read_connect_ip_setup(response2.await.unwrap()).await;
        let CapsuleFrame::AddressAssign(assigned2) = &frames2[0] else {
            panic!("expected ADDRESS_ASSIGN");
        };
        let client2_v6 = assigned2
            .iter()
            .find_map(|entry| match entry.ip {
                IpAddress::V6(ip) => Some(ip),
                IpAddress::V4(_) => None,
            })
            .unwrap();

        let mut combined = encode_packet(&make_v6_udp(
            client2_v6,
            "2001:db8::30".parse().unwrap(),
            1350,
        ))
        .to_vec();
        encoder::encode(
            &CapsuleFrame::AddressRequest(vec![masque::capsule::AssignedAddress {
                request_id: 77,
                ip: IpAddress::V6(Ipv6Addr::UNSPECIFIED),
                prefix_len: 128,
            }]),
            &mut combined,
        );
        request_body2
            .send_data(Bytes::from(combined), true)
            .unwrap();

        let mut decoder2 = CapsuleDecoder::new();
        let mut saw_address_reply = false;
        let mut v6_ptbs = Vec::new();
        loop {
            match tokio::time::timeout(Duration::from_secs(3), response_body2.data())
                .await
                .expect("timed out waiting for response FIN")
            {
                Some(Ok(chunk)) => {
                    response_body2
                        .flow_control()
                        .release_capacity(chunk.len())
                        .unwrap();
                    for frame in decoder2.decode(&chunk).unwrap() {
                        match frame {
                            CapsuleFrame::AddressAssign(_) => saw_address_reply = true,
                            CapsuleFrame::Datagram(raw) => {
                                let pkt = if context_free {
                                    raw.as_slice()
                                } else if raw.first() == Some(&0) {
                                    &raw[1..]
                                } else {
                                    continue;
                                };
                                v6_ptbs.push(pkt.to_vec());
                            }
                            _ => {}
                        }
                    }
                }
                Some(Err(err)) => panic!("unexpected H2 error on mixed final frame: {err}"),
                None => break,
            }
        }
        assert!(
            saw_address_reply,
            "ADDRESS_ASSIGN missing on mixed final frame"
        );
        assert_eq!(v6_ptbs.len(), 1, "IPv6 PTB missing on mixed final frame");
        assert_eq!(v6_ptbs[0][8..24], gw_v6.octets());
        assert_eq!(
            u32::from_be_bytes([
                v6_ptbs[0][44],
                v6_ptbs[0][45],
                v6_ptbs[0][46],
                v6_ptbs[0][47]
            ]),
            1280
        );
        let emb6 = masque::ip_packet::parse_icmp_error_embedded(&v6_ptbs[0]).unwrap();
        assert_eq!(emb6.info.src, IpAddr::V6(client2_v6));
    }

    let rendered = support::scrape_metrics(metrics_addr);
    assert!(
        rendered.contains("direction=\"to_client\"} 4\n"),
        "expected 4 final-frame PTBs:\n{rendered}"
    );

    driver.abort();
    server_task.abort();
}
