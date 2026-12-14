use super::*;

#[path = "../support/ip_ptb.rs"]
mod ptb_support;

#[test]
#[ignore = "requires an isolated Linux network namespace and TUN; run tests/connect-ip-ptb.sh"]
fn http2_reverse_icmp_ptb_delivers_with_default_accept_local_zero() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    let tun_name = "masque_h2_ptb";
    let files = TestFiles::new();
    let mut config = http2_config(&files);
    ptb_support::configure(&mut config, tun_name, 1500);
    config.http2.max_datagram_size = 1280;
    config.observability.listen_addr = Some("127.0.0.1:0".parse().unwrap());

    let (addr, metrics_addr, server_task, _client_guard) = runtime.block_on(async {
        let mut server = Server::bind(config).await.unwrap();
        let addr = server.listen_addrs()[0];
        let metrics_addr = server.observability_addr().unwrap();
        let server_task = tokio::spawn(async move { server.run().await.unwrap() });
        let (mut client, driver) = connect_h2(addr).await;
        let (response, request_body) = client
            .send_request(connect_ip_request("connect-ip"), false)
            .unwrap();
        let (frames, response_body) = read_connect_ip_setup(response.await.unwrap()).await;
        let (client_v4, client_v6) = ptb_support::assigned_pair(&frames);
        ptb_support::assert_default_accept_local_zero(tun_name);

        let rt_handle = tokio::runtime::Handle::current();
        tokio::task::spawn_blocking(move || {
            ptb_support::verify_reverse_ptb_delivery(client_v4, client_v6, 1280, 1280, || {});
            drop(rt_handle);
        })
        .await
        .unwrap();

        drop(response_body);
        drop(request_body);
        driver.abort();
        (addr, metrics_addr, server_task, client)
    });
    let _ = addr;

    let rendered = support::scrape_metrics(metrics_addr);
    assert!(
        rendered.contains("direction=\"to_tun\"} 2\n"),
        "expected 2 reverse PTBs sent to TUN:\n{rendered}"
    );
    server_task.abort();
}
