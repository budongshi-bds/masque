//! HTTP/3 shard output operations.

use super::*;
use crate::tunnel::tcp::PendingTcpTunnel;
use crate::tunnel::tcp::TcpTunnel;
use crate::tunnel::udp::UdpTunnel;

const MAX_READY_BATCH_CONNECTIONS: usize = 8;

/// Cap per-quantum UDP GSO coalescing on `io_uring` native-datagram
/// connections so combined QUIC+target rounds do not emit 32-segment
/// unpaced super-packets that burst-lock interactive datagram peers.
/// Bulk TCP/stream connections coalesce up to the per-batch datagram ceiling.
#[cfg(target_os = "linux")]
const MAX_URING_UDP_GSO_SEGMENTS: usize = 8;

#[cfg(target_os = "linux")]
const BATCH_BYTE_LIMIT: usize = crate::net::quic::UDP_MAX_GSO_PAYLOAD;
#[cfg(not(target_os = "linux"))]
const BATCH_BYTE_LIMIT: usize = MAX_DATAGRAM_SIZE;

fn effective_send_quantum(
    share_connection: bool,
    quiche_send_quantum: usize,
    max_packet_size: usize,
    cap_udp_gso_burst: bool,
) -> usize {
    let quantum = if share_connection {
        quiche_send_quantum
            .max(max_packet_size)
            .min(MAX_DATAGRAM_SIZE)
    } else {
        MAX_DATAGRAM_SIZE
    };
    #[cfg(target_os = "linux")]
    if cap_udp_gso_burst {
        return quantum.min(max_packet_size.saturating_mul(MAX_URING_UDP_GSO_SEGMENTS));
    }
    #[cfg(not(target_os = "linux"))]
    let _ = cap_udp_gso_burst;
    quantum
}

/// quiche can prefer STREAM data over the DATAGRAM at the head of the queue.
/// Drain any ordinary packet at the baseline limit before giving a pending
/// probe extra space. Only retry when quiche serialized nothing.
#[inline]
fn send_quic_packet(
    quic: &mut crate::connection::ServerQuic,
    out: &mut [u8],
    probe_queued: bool,
) -> Result<(usize, quiche::SendInfo), quiche::Error> {
    use crate::tunnel::ip_mtu::QUIC_MIN_UDP_PAYLOAD_SIZE;
    if probe_queued && out.len() > QUIC_MIN_UDP_PAYLOAD_SIZE {
        match quic.send(&mut out[..QUIC_MIN_UDP_PAYLOAD_SIZE]) {
            Err(quiche::Error::Done) => {}
            result => return result,
        }
    }
    quic.send(out)
}

impl Shard {
    /// Reject unverified Basic credentials with the same empty 404 as an
    /// unsupported request, including when verification is overloaded.
    pub(super) fn send_auth_rejection(
        h3: &mut quiche::h3::Connection,
        quic: &mut crate::connection::ServerQuic,
        pending_errors: &mut crate::connection::PendingErrorResponses,
        stream_id: u64,
    ) {
        Self::send_error_response(h3, quic, pending_errors, stream_id, 404);
    }

    /// Send an HTTP error response.
    pub(super) fn send_error_response(
        h3: &mut quiche::h3::Connection,
        quic: &mut crate::connection::ServerQuic,
        pending_errors: &mut crate::connection::PendingErrorResponses,
        stream_id: u64,
        status: u16,
    ) {
        pending_errors.send(h3, quic, stream_id, status);
    }

    /// Retry blocked HTTP/3 error responses before bulk TCP response bodies
    /// consume freshly arrived `MAX_DATA` connection flow-control credit.
    pub(super) fn retry_error_responses(&mut self, dirty: &[u64]) {
        for index in dirty {
            let Some(client) = self.connections.get_mut(index) else {
                continue;
            };
            if client.pending_error_responses.is_empty()
                || client.quic.local_error().is_some()
                || client.quic.is_draining()
                || client.quic.is_closed()
            {
                continue;
            }
            if let Some(h3) = client.h3.as_mut() {
                client.pending_error_responses.retry(h3, &mut client.quic);
            }
        }
    }

    /// Drive the connections with work pending: handle timers, flush outgoing
    /// packets, and queue each one's next wakeup.
    pub(super) async fn drive_connections(
        &mut self,
        dirty: &[u64],
        out: &mut [u8],
        batch: &mut SendPacketBatch,
        pacing_timer: crate::connection::PacingTimer,
    ) {
        self.drive_connections_with_clock(dirty, out, batch, pacing_timer, Instant::now)
            .await;
    }

    async fn drive_connections_with_clock<F: FnMut() -> Instant>(
        &mut self,
        dirty: &[u64],
        out: &mut [u8],
        batch: &mut SendPacketBatch,
        pacing_timer: crate::connection::PacingTimer,
        mut clock: F,
    ) {
        let mtu_policy = self.ipv6_mtu_policy();
        let socket = self.socket.as_mut().expect("Tokio shard socket present");
        let connections = &mut self.connections;
        let timers = &mut self.timers;
        let metrics = &self.metrics;
        let max_datagram_size = self.max_datagram_size;
        let share_ready = cfg!(target_os = "linux") && dirty.len() > 1;
        batch.clear();

        for (position, index) in dirty.iter().enumerate() {
            // Bound how many other connections can run before an already
            // ready packet leaves, including connections with no output.
            if share_ready
                && position.is_multiple_of(MAX_READY_BATCH_CONNECTIONS)
                && !batch.is_empty()
            {
                Self::flush_ready_batch(socket, batch, metrics).await;
            }
            let Some(client) = connections.get_mut(index) else {
                continue;
            };
            let share_connection = share_ready
                && !client.streams.rows::<UdpTunnel>().is_empty()
                && client.native_datagrams()
                && client.streams.rows::<TcpTunnel>().is_empty()
                && client.streams.rows::<PendingTcpTunnel>().is_empty()
                && client.deferred_send.deadline().is_none();
            if !share_connection && !batch.is_empty() {
                Self::flush_ready_batch(socket, batch, metrics).await;
            }

            client.expire_first_auth();
            client.quic.on_timeout();
            if client.quic.local_error().is_some()
                || client.quic.is_draining()
                || client.quic.is_closed()
            {
                client.deferred_send.discard();
                client.pending_error_responses.clear();
            } else {
                let _ = Self::handle_path_events(Some(&self.shared), metrics, client, mtu_policy);
                if let Some(h3) = client.h3.as_mut() {
                    client.pending_error_responses.retry(h3, &mut client.quic);
                }
            }
            client.flush_capsule_output();
            let pacing_horizon = client.pacing_horizon(pacing_timer);
            if client.is_authenticated_active() {
                self.shared
                    .record_pacing_horizon(pacing_timer, pacing_horizon);
            }
            let allow_deferred_prefetch = client.allows_deferred_prefetch();

            // Drain up to a bounded batch of pacing-ready packets per iteration
            // without truncating single-connection streams at minimum quantum.
            loop {
                let queued_before = batch.packet_count();
                batch.start_group();
                let max_packet_size = client.quic.max_send_udp_payload_size();
                let initial_caps = client.quic_write_caps(
                    mtu_policy.discover_pmtu,
                    max_datagram_size,
                    MAX_DATAGRAM_SIZE,
                );
                let effective_max_packet_size =
                    max_packet_size.min(initial_caps.fallback_cap).max(1);
                let send_quantum = effective_send_quantum(
                    share_connection,
                    client.quic.send_quantum(),
                    effective_max_packet_size,
                    false,
                );
                let mut generated_bytes = 0;
                let mut quiche_done = false;
                let mut pacing_blocked = false;
                let mut quantum_now: Option<Instant> = None;

                // `quiche::Connection::send()` serializes and accounts a
                // packet before returning its desired release time. Resume a
                // group retained by the previous loop once its first packet
                // is due. Release up to one pacing horizon ahead to batch sends.
                if let Some(deadline) = client.deferred_send.deadline() {
                    let now = *quantum_now.get_or_insert_with(&mut clock);
                    if deadline > now {
                        break;
                    }
                    let release_horizon = now + pacing_horizon;
                    while batch.packet_count() < MAX_BATCH_PACKETS
                        && let Some((packet, send_info)) =
                            client.deferred_send.take_if_due(release_horizon)
                    {
                        generated_bytes += packet.len();
                        batch.push(&packet, send_info, socket.udp_gso_enabled(), send_quantum);
                        client.deferred_send.recycle(packet);
                    }
                    pacing_blocked = client.deferred_send.deadline().is_some();
                }

                while !pacing_blocked
                    && batch.packet_count() + client.deferred_send.len() < MAX_BATCH_PACKETS
                    // Keep combined batch payloads bounded, even when a single
                    // connection coalesces beyond its minimum BBRv2 quantum.
                    && (batch.packet_count() == queued_before
                        || batch
                            .byte_count()
                            .saturating_add(effective_max_packet_size)
                            <= BATCH_BYTE_LIMIT)
                    && generated_bytes < send_quantum
                    && client.deferred_send.has_capacity(effective_max_packet_size)
                {
                    let caps = client.quic_write_caps(
                        mtu_policy.discover_pmtu,
                        max_datagram_size,
                        MAX_DATAGRAM_SIZE,
                    );
                    let probe_pre_send = client.capture_migrated_probe_send_snapshot();
                    let mut probe_send_info: Option<quiche::SendInfo> = None;
                    let write = {
                        let quic = &mut client.quic;
                        let deferred = &mut client.deferred_send;
                        let mut handle_packet =
                            |packet: &[u8], send_info: quiche::SendInfo| -> bool {
                                probe_send_info = Some(send_info);
                                // Serialize a bounded group ahead of its release time.
                                // Pure TCP connections may prefetch across one horizon;
                                // datagram/mixed connections hold at most one boundary packet.
                                let immediate = deferred.len() == 0 && {
                                    let cached = *quantum_now.get_or_insert_with(&mut clock);
                                    crate::connection::within_pacing_horizon(
                                        cached,
                                        send_info.at,
                                        pacing_horizon,
                                    ) || {
                                        let fresh = clock();
                                        quantum_now = Some(fresh);
                                        crate::connection::within_pacing_horizon(
                                            fresh,
                                            send_info.at,
                                            pacing_horizon,
                                        )
                                    }
                                };
                                if immediate {
                                    true
                                } else {
                                    deferred.schedule(packet, send_info);
                                    if !allow_deferred_prefetch
                                        || !deferred.can_prefetch(pacing_horizon)
                                    {
                                        pacing_blocked = true;
                                    }
                                    false
                                }
                            };

                        match batch.try_write_in_place(
                            caps.write_cap,
                            socket.udp_gso_enabled(),
                            send_quantum,
                            |buf| send_quic_packet(quic, buf, probe_pre_send.is_some()),
                            |packet, send_info| handle_packet(packet, send_info),
                        ) {
                            Ok((write, _accepted)) => write,
                            Err(quiche::Error::BufferTooShort)
                                if caps.write_cap < caps.fallback_cap =>
                            {
                                let fallback_len = caps.fallback_cap.min(out.len());
                                let (write, send_info) = match send_quic_packet(
                                    quic,
                                    &mut out[..fallback_len],
                                    probe_pre_send.is_some(),
                                ) {
                                    Ok(v) => v,
                                    Err(quiche::Error::Done) => {
                                        quiche_done = true;
                                        break;
                                    }
                                    Err(e) => {
                                        error!(%e, "quiche send error");
                                        quic.close(false, 0x1, b"send error").ok();
                                        deferred.discard();
                                        quiche_done = true;
                                        break;
                                    }
                                };
                                if handle_packet(&out[..write], send_info) {
                                    batch.push(
                                        &out[..write],
                                        send_info,
                                        socket.udp_gso_enabled(),
                                        send_quantum,
                                    );
                                }
                                write
                            }
                            Err(quiche::Error::Done) => {
                                quiche_done = true;
                                break;
                            }
                            Err(e) => {
                                error!(%e, "quiche send error");
                                quic.close(false, 0x1, b"send error").ok();
                                deferred.discard();
                                quiche_done = true;
                                break;
                            }
                        }
                    };
                    if let Some(pre_send) = probe_pre_send {
                        let send_now = *quantum_now.get_or_insert_with(&mut clock);
                        client.observe_migrated_probe_send(
                            pre_send,
                            write,
                            probe_send_info,
                            send_now,
                        );
                    }

                    generated_bytes += write;
                }

                if batch.packet_count() == queued_before {
                    break;
                }

                let deferred = client.deferred_send.deadline().is_some();
                if share_connection
                    && quiche_done
                    && !deferred
                    && batch.packet_count() < MAX_BATCH_PACKETS
                    && batch.byte_count().saturating_add(effective_max_packet_size)
                        <= BATCH_BYTE_LIMIT
                {
                    // Only share a completed quantum of already ready packets.
                    // Flush in this round, without waiting for another event.
                    break;
                }
                Self::flush_ready_batch(socket, batch, metrics).await;
                if quiche_done || pacing_blocked || deferred {
                    break;
                }
            }

            // quiche's timer moves on nearly every recv and send, so the
            // connection's next wakeup is only knowable once it is fully
            // driven.
            Self::reschedule(client, timers);
            client.sync_metrics();
        }
        if !batch.is_empty() {
            Self::flush_ready_batch(socket, batch, metrics).await;
        }
    }

    async fn flush_ready_batch(
        socket: &mut QuicUdpSocket,
        batch: &mut SendPacketBatch,
        metrics: &ShardMetrics,
    ) {
        let udp_gso_before_send = socket.udp_gso_enabled();
        match socket.send_batch(batch).await {
            Ok(()) => metrics.record_send_batch(batch.packet_count(), batch.byte_count()),
            Err(error) => warn!(%error, "socket send error"),
        }
        if udp_gso_before_send && !socket.udp_gso_enabled() {
            metrics.disable_udp_gso();
        }
        batch.clear();
    }

    /// Drive dirty connections directly into `ShardUring`'s pinned send slots.
    /// Returns `true` when queued QUIC send SQEs remain unsubmitted.
    #[cfg(target_os = "linux")]
    pub(super) fn drive_connections_uring(
        &mut self,
        dirty: &[u64],
        out: &mut [u8],
        uring: &mut crate::net::quic_uring::ShardUring,
        std_socket: &std::net::UdpSocket,
    ) -> bool {
        let mtu_policy = self.ipv6_mtu_policy();
        let connections = &mut self.connections;
        let timers = &mut self.timers;
        let metrics = &self.metrics;
        let max_datagram_size = self.max_datagram_size;
        let share_ready = dirty.len() > 1;
        let mut batch_packets = 0usize;
        let mut batch_bytes = 0usize;
        let mut has_unsubmitted_quic_sends = false;

        for (position, index) in dirty.iter().enumerate() {
            if share_ready
                && position.is_multiple_of(MAX_READY_BATCH_CONNECTIONS)
                && batch_packets > 0
            {
                uring.finish_quic_group(std_socket, metrics);
                has_unsubmitted_quic_sends = true;
                if uring.pending_sqes() > 0 {
                    let _ = uring.submit();
                    self.shared.record_uring_quic_send_submit();
                    has_unsubmitted_quic_sends = false;
                }
                batch_packets = 0;
                batch_bytes = 0;
            }
            let Some(client) = connections.get_mut(index) else {
                continue;
            };
            let udp_datagram_only = !client.streams.rows::<UdpTunnel>().is_empty()
                && client.native_datagrams()
                && client.streams.rows::<TcpTunnel>().is_empty()
                && client.streams.rows::<PendingTcpTunnel>().is_empty();
            let share_connection =
                share_ready && udp_datagram_only && client.deferred_send.deadline().is_none();
            if !share_connection && batch_packets > 0 {
                uring.finish_quic_group(std_socket, metrics);
                has_unsubmitted_quic_sends = true;
                batch_packets = 0;
                batch_bytes = 0;
            }

            client.expire_first_auth();
            client.quic.on_timeout();
            if client.quic.local_error().is_some()
                || client.quic.is_draining()
                || client.quic.is_closed()
            {
                client.deferred_send.discard();
                client.pending_error_responses.clear();
            } else {
                let _ = Self::handle_path_events(Some(&self.shared), metrics, client, mtu_policy);
                if let Some(h3) = client.h3.as_mut() {
                    client.pending_error_responses.retry(h3, &mut client.quic);
                }
            }
            client.flush_capsule_output();
            let pacing_horizon = client.pacing_horizon(crate::connection::PacingTimer::Precise);
            let allow_deferred_prefetch = client.allows_deferred_prefetch();

            loop {
                let queued_before = batch_packets;
                uring.start_quic_group(std_socket, metrics);
                let max_packet_size = client.quic.max_send_udp_payload_size();
                let initial_caps = client.quic_write_caps(
                    mtu_policy.discover_pmtu,
                    max_datagram_size,
                    MAX_DATAGRAM_SIZE,
                );
                let effective_max_packet_size =
                    max_packet_size.min(initial_caps.fallback_cap).max(1);
                let cap_udp_gso_burst = uring.udp_gso_enabled() && udp_datagram_only;
                let max_quantum_packets = if cap_udp_gso_burst {
                    MAX_URING_UDP_GSO_SEGMENTS
                } else {
                    MAX_BATCH_PACKETS
                };
                let send_quantum = effective_send_quantum(
                    share_connection,
                    client.quic.send_quantum(),
                    effective_max_packet_size,
                    cap_udp_gso_burst,
                );
                let mut generated_bytes = 0;
                let mut quiche_done = false;
                let mut pacing_blocked = false;
                let mut quantum_now: Option<Instant> = None;

                if let Some(deadline) = client.deferred_send.deadline() {
                    let now = *quantum_now.get_or_insert_with(Instant::now);
                    if deadline > now {
                        break;
                    }
                    let release_horizon = now + pacing_horizon;
                    while batch_packets - queued_before < max_quantum_packets
                        && batch_packets < MAX_BATCH_PACKETS
                        && let Some((packet, send_info)) =
                            client.deferred_send.take_if_due(release_horizon)
                    {
                        generated_bytes += packet.len();
                        batch_packets += 1;
                        batch_bytes += packet.len();
                        uring.push_quic_packet(
                            &packet,
                            send_info,
                            send_quantum,
                            true,
                            std_socket,
                            metrics,
                        );
                        client.deferred_send.recycle(packet);
                    }
                    pacing_blocked = client.deferred_send.deadline().is_some();
                }

                while !pacing_blocked
                    && batch_packets - queued_before < max_quantum_packets
                    && batch_packets + client.deferred_send.len() < MAX_BATCH_PACKETS
                    && (batch_packets == queued_before
                        || batch_bytes.saturating_add(effective_max_packet_size)
                            <= BATCH_BYTE_LIMIT)
                    && generated_bytes < send_quantum
                    && client.deferred_send.has_capacity(effective_max_packet_size)
                {
                    let caps = client.quic_write_caps(
                        mtu_policy.discover_pmtu,
                        max_datagram_size,
                        MAX_DATAGRAM_SIZE,
                    );
                    let probe_pre_send = client.capture_migrated_probe_send_snapshot();
                    let mut probe_send_info: Option<quiche::SendInfo> = None;
                    let write = {
                        let quic = &mut client.quic;
                        let deferred = &mut client.deferred_send;
                        let mut handle_packet =
                            |packet: &[u8], send_info: quiche::SendInfo| -> bool {
                                probe_send_info = Some(send_info);
                                let immediate = deferred.len() == 0 && {
                                    let cached = *quantum_now.get_or_insert_with(Instant::now);
                                    crate::connection::within_pacing_horizon(
                                        cached,
                                        send_info.at,
                                        pacing_horizon,
                                    ) || {
                                        let fresh = Instant::now();
                                        quantum_now = Some(fresh);
                                        crate::connection::within_pacing_horizon(
                                            fresh,
                                            send_info.at,
                                            pacing_horizon,
                                        )
                                    }
                                };
                                if immediate {
                                    true
                                } else {
                                    deferred.schedule(packet, send_info);
                                    if !allow_deferred_prefetch
                                        || !deferred.can_prefetch(pacing_horizon)
                                    {
                                        pacing_blocked = true;
                                    }
                                    false
                                }
                            };

                        match uring.try_write_quic_in_place(
                            caps.write_cap,
                            send_quantum,
                            true,
                            std_socket,
                            metrics,
                            |buf| send_quic_packet(quic, buf, probe_pre_send.is_some()),
                            |packet, send_info| handle_packet(packet, send_info),
                        ) {
                            Ok((write, accepted)) => {
                                if accepted {
                                    batch_packets += 1;
                                    batch_bytes += write;
                                }
                                write
                            }
                            Err(quiche::Error::BufferTooShort)
                                if caps.write_cap < caps.fallback_cap =>
                            {
                                let fallback_len = caps.fallback_cap.min(out.len());
                                let (write, send_info) = match send_quic_packet(
                                    quic,
                                    &mut out[..fallback_len],
                                    probe_pre_send.is_some(),
                                ) {
                                    Ok(v) => v,
                                    Err(quiche::Error::Done) => {
                                        quiche_done = true;
                                        break;
                                    }
                                    Err(e) => {
                                        error!(%e, "quiche send error");
                                        quic.close(false, 0x1, b"send error").ok();
                                        deferred.discard();
                                        quiche_done = true;
                                        break;
                                    }
                                };
                                if handle_packet(&out[..write], send_info) {
                                    uring.push_quic_packet(
                                        &out[..write],
                                        send_info,
                                        send_quantum,
                                        true,
                                        std_socket,
                                        metrics,
                                    );
                                    batch_packets += 1;
                                    batch_bytes += write;
                                }
                                write
                            }
                            Err(quiche::Error::Done) => {
                                quiche_done = true;
                                break;
                            }
                            Err(e) => {
                                error!(%e, "quiche send error");
                                quic.close(false, 0x1, b"send error").ok();
                                deferred.discard();
                                quiche_done = true;
                                break;
                            }
                        }
                    };
                    if let Some(pre_send) = probe_pre_send {
                        let send_now = *quantum_now.get_or_insert_with(Instant::now);
                        client.observe_migrated_probe_send(
                            pre_send,
                            write,
                            probe_send_info,
                            send_now,
                        );
                    }

                    generated_bytes += write;
                }

                if batch_packets == queued_before {
                    break;
                }

                let deferred = client.deferred_send.deadline().is_some();
                if share_connection
                    && quiche_done
                    && !deferred
                    && batch_packets < MAX_BATCH_PACKETS
                    && batch_bytes.saturating_add(effective_max_packet_size) <= BATCH_BYTE_LIMIT
                {
                    break;
                }
                uring.finish_quic_group(std_socket, metrics);
                has_unsubmitted_quic_sends = true;
                batch_packets = 0;
                batch_bytes = 0;
                if quiche_done || pacing_blocked || deferred {
                    break;
                }
                let _ = uring.submit();
                self.shared.record_uring_quic_send_submit();
                has_unsubmitted_quic_sends = false;
            }

            Self::reschedule(client, timers);
            client.sync_metrics();
        }
        if batch_packets > 0 {
            uring.finish_quic_group(std_socket, metrics);
            has_unsubmitted_quic_sends = true;
        }
        has_unsubmitted_quic_sends
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admission::SourceAdmissionLimiter;
    use crate::connection::{
        CONN_ID_LEN, ClientConnection, PACING_HORIZON, PacingTimer, ServerBufFactory,
    };
    use crate::datagram::DatagramHeader;
    use crate::metrics::Metrics;
    use crate::tunnel::ip::IpTunnel;
    use crate::tunnel::resolver::ResolverBudget;
    use crate::tunnel::tcp::PendingTcpTunnel;
    use crate::tunnel::udp::{EarlyUdpBudget, PendingUdpTunnel};
    use quiche::test_utils::{Pipe, emit_flight, process_flight};

    fn established_client_with_rtt(
        one_way_delay: Option<Duration>,
        cc_algorithm: Option<&str>,
    ) -> (Pipe<ServerBufFactory>, ClientConnection) {
        let dir = crate::test_support::TempDir::new("shard-output-pacing");
        let (cert, key, _) =
            crate::test_support::write_ec_identity(dir.path(), "server", Some("localhost"), true);
        let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
        config
            .load_cert_chain_from_pem_file(cert.to_str().unwrap())
            .unwrap();
        config
            .load_priv_key_from_pem_file(key.to_str().unwrap())
            .unwrap();
        config.set_application_protos(&[b"h3"]).unwrap();
        config.set_max_idle_timeout(30_000);
        config.verify_peer(false);
        config.enable_dgram(true, 8, 8);
        if let Some(cc) = cc_algorithm {
            config.set_cc_algorithm_name(cc).unwrap();
        }

        let mut pipe = Pipe::<ServerBufFactory>::with_config_and_buf(&mut config).unwrap();
        if let Some(delay) = one_way_delay {
            while !pipe.client.is_established() || !pipe.server.is_established() {
                let c2s = emit_flight(&mut pipe.client).unwrap();
                std::thread::sleep(delay);
                process_flight(&mut pipe.server, c2s).unwrap();

                let s2c = emit_flight(&mut pipe.server).unwrap();
                std::thread::sleep(delay);
                process_flight(&mut pipe.client, s2c).unwrap();
            }
            pipe.advance().unwrap();
        } else {
            pipe.handshake().unwrap();
        }

        let local: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let peer: SocketAddr = "127.0.0.1:50001".parse().unwrap();
        let mut dummy_cfg = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
        let dummy_id = [0xbb; CONN_ID_LEN];
        let dummy_quic = quiche::connect_with_buffer_factory(
            Some("localhost"),
            &quiche::ConnectionId::from_ref(&dummy_id),
            local,
            peer,
            &mut dummy_cfg,
        )
        .unwrap();
        let quic = std::mem::replace(&mut pipe.server, dummy_quic);
        let metrics = Metrics::new(false)
            .register_listener(local, "http3", "none", 1, false, false)
            .remove(0);
        let client = ClientConnection::new(
            quic,
            0,
            metrics,
            SourceAdmissionLimiter::new(1)
                .try_acquire(peer.ip())
                .unwrap(),
            [0xaa; CONN_ID_LEN],
            ResolverBudget::default().connection(),
        );
        (pipe, client)
    }

    fn established_client() -> (Pipe<ServerBufFactory>, ClientConnection) {
        established_client_with_rtt(None, None)
    }

    #[test]
    fn pacing_predicates_cover_tcp_udp_ip_mixed_unauthenticated_and_closing() {
        let (_pipe, mut client) = established_client();
        let info = quiche::SendInfo {
            from: "127.0.0.1:443".parse().unwrap(),
            to: "127.0.0.1:50001".parse().unwrap(),
            at: Instant::now() + Duration::from_millis(2),
        };
        client.deferred_send.schedule(b"pkt", info);

        // No tunnels yet: not authenticated-active for extended pacing.
        assert!(!client.is_authenticated_active());
        assert!(!client.uses_precise_pacing());
        assert_eq!(client.pacing_horizon(PacingTimer::Coarse), PACING_HORIZON);

        // Pure TCP tunnel: precise wakeup enabled, multi-packet prefetch allowed,
        // and coarse timer uses quiche's RTT-scaled release horizon.
        client.streams.insert(0, PendingTcpTunnel::staging(0));
        assert!(client.is_authenticated_active());
        assert!(client.uses_precise_pacing());
        assert!(!client.has_datagram_tunnels());
        assert!(client.allows_deferred_prefetch());
        assert_eq!(client.pacing_horizon(PacingTimer::Precise), PACING_HORIZON);
        assert_eq!(
            client.pacing_horizon(PacingTimer::Coarse),
            client.quic.max_release_into_future()
        );

        // Unauthenticated connection never enables precise wakeup or widened horizon.
        client.first_auth_deadline = Some(Instant::now() + Duration::from_secs(10));
        assert!(!client.is_authenticated_active());
        assert!(!client.uses_precise_pacing());
        assert_eq!(client.pacing_horizon(PacingTimer::Coarse), PACING_HORIZON);
        client.first_auth_deadline = None;

        // Mixed TCP + UDP: precise timer stays enabled, but multi-packet prefetch
        // is disabled so datagrams do not queue behind prefetched TCP bursts.
        client.streams.insert(
            4,
            PendingUdpTunnel::new(DatagramHeader::new(4).unwrap(), EarlyUdpBudget::default()),
        );
        assert!(client.uses_precise_pacing());
        assert!(client.has_datagram_tunnels());
        assert!(!client.allows_deferred_prefetch());

        // CONNECT-IP only: also gets precise wakeup and single-packet pacing boundary.
        client.streams.remove::<PendingTcpTunnel>(&0);
        client.streams.remove::<PendingUdpTunnel>(&4);
        client.streams.insert(8, IpTunnel::new(8));
        assert!(client.uses_precise_pacing());
        assert!(client.has_datagram_tunnels());
        assert!(!client.allows_deferred_prefetch());

        // Closing/draining connections drop precise pacing and discard deferred packets.
        client.quic.close(false, 0x0, b"closing").unwrap();
        assert!(!client.is_authenticated_active());
        assert!(!client.uses_precise_pacing());
        assert_eq!(client.pacing_horizon(PacingTimer::Coarse), PACING_HORIZON);
    }

    #[test]
    fn effective_send_quantum_avoids_two_packet_floor_for_unshared_flows() {
        let two_packet_floor = 2 * 1350;
        assert_eq!(
            effective_send_quantum(false, two_packet_floor, 1350, false),
            MAX_DATAGRAM_SIZE
        );
        assert_eq!(
            effective_send_quantum(true, two_packet_floor, 1350, false),
            two_packet_floor
        );
        assert_eq!(effective_send_quantum(true, 900, 1350, false), 1350);
        #[cfg(target_os = "linux")]
        {
            assert_eq!(
                effective_send_quantum(false, two_packet_floor, 1350, true),
                MAX_URING_UDP_GSO_SEGMENTS * 1350
            );
            assert_eq!(
                effective_send_quantum(true, 32 * 1350, 1350, true),
                MAX_URING_UDP_GSO_SEGMENTS * 1350
            );
        }
    }

    async fn bind_test_server(label: &str) -> crate::server::Server {
        let dir = crate::test_support::TempDir::new(label);
        let (cert, key, _) =
            crate::test_support::write_ec_identity(dir.path(), "server", Some("localhost"), true);
        let mut config = crate::config::ServerConfig::default();
        config.tls.cert_path = cert;
        config.tls.key_path = key;
        config.listeners[0].listen_addr = "127.0.0.1:0".parse().unwrap();
        config.listeners[0].shards = 1;
        config.listeners[0].auth.enabled = false;
        config.ip_proxy.enabled = false;
        config.quic.enable_io_uring = false;
        config.quic.enable_udp_gso = false;
        config.quic.cc_algorithm = "bbr2".into();
        crate::server::Server::bind(config).await.unwrap()
    }

    #[tokio::test]
    async fn drive_connections_uses_widened_coarse_horizon_at_high_rtt() {
        let mut server = bind_test_server("shard-output-coarse-horizon").await;
        let shard_addr = server.listen_addrs()[0];
        let shard = &mut server.shards[0];

        let peer_rx = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        peer_rx
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let peer_addr = peer_rx.local_addr().unwrap();

        let (_pipe, mut client) =
            established_client_with_rtt(Some(Duration::from_millis(60)), Some("bbr2"));
        assert_eq!(
            client.quic.max_release_into_future(),
            Duration::from_millis(5),
            "expected ~120ms handshake RTT to clamp quiche pacing horizon to 5ms"
        );
        client.streams.insert(0, PendingTcpTunnel::staging(0));
        client.streams.insert(
            4,
            PendingUdpTunnel::new(DatagramHeader::new(4).unwrap(), EarlyUdpBudget::default()),
        );
        shard.connections.insert(1, client);

        let fixed_now = Instant::now();
        let schedule_boundary_packets = |client: &mut ClientConnection| {
            client.deferred_send.discard();
            for (payload, offset) in [
                (&b"due-now"[..], Duration::ZERO),
                (&b"at-1ms"[..], Duration::from_millis(1)),
                (&b"past-1ms"[..], Duration::from_micros(1_001)),
                (&b"at-5ms"[..], Duration::from_millis(5)),
                (&b"past-5ms"[..], Duration::from_micros(5_001)),
            ] {
                client.deferred_send.schedule(
                    payload,
                    quiche::SendInfo {
                        from: shard_addr,
                        to: peer_addr,
                        at: fixed_now + offset,
                    },
                );
            }
        };
        let recv_udp = |rx: &std::net::UdpSocket, expected: usize| -> Vec<Vec<u8>> {
            let mut out = Vec::new();
            let mut buf = [0u8; 256];
            rx.set_nonblocking(false).unwrap();
            rx.set_read_timeout(Some(Duration::from_millis(200)))
                .unwrap();
            for _ in 0..expected {
                if let Ok((len, _)) = rx.recv_from(&mut buf) {
                    out.push(buf[..len].to_vec());
                } else {
                    break;
                }
            }
            rx.set_nonblocking(true).unwrap();
            while let Ok((len, _)) = rx.recv_from(&mut buf) {
                out.push(buf[..len].to_vec());
            }
            out
        };

        let mut out = vec![0u8; MAX_DATAGRAM_SIZE];
        let mut batch = SendPacketBatch::new();

        // Precise timer keeps a strict 1 ms pacing horizon even if thread
        // preemption delays driving past 1 ms.
        schedule_boundary_packets(shard.connections.get_mut(&1).unwrap());
        std::thread::sleep(Duration::from_millis(5));
        shard
            .drive_connections_with_clock(&[1], &mut out, &mut batch, PacingTimer::Precise, || {
                fixed_now
            })
            .await;
        assert_eq!(
            recv_udp(&peer_rx, 2),
            vec![b"due-now".to_vec(), b"at-1ms".to_vec()]
        );
        assert_eq!(shard.connections.get(&1).unwrap().deferred_send.len(), 3);
        assert_eq!(
            shard.connections.get(&1).unwrap().deferred_send.deadline(),
            Some(fixed_now + Duration::from_micros(1_001))
        );
        assert_eq!(
            shard
                .shared
                .max_precise_pacing_horizon_us
                .load(Ordering::Acquire),
            1_000
        );

        // Coarse timer on mixed TCP+UDP widens horizon to 5 ms and stops at 5 ms.
        schedule_boundary_packets(shard.connections.get_mut(&1).unwrap());
        shard
            .drive_connections_with_clock(&[1], &mut out, &mut batch, PacingTimer::Coarse, || {
                fixed_now
            })
            .await;
        assert_eq!(
            recv_udp(&peer_rx, 4),
            vec![
                b"due-now".to_vec(),
                b"at-1ms".to_vec(),
                b"past-1ms".to_vec(),
                b"at-5ms".to_vec(),
            ]
        );
        assert_eq!(shard.connections.get(&1).unwrap().deferred_send.len(), 1);
        assert_eq!(
            shard.connections.get(&1).unwrap().deferred_send.deadline(),
            Some(fixed_now + Duration::from_micros(5_001))
        );
        assert_eq!(
            shard
                .shared
                .max_coarse_pacing_horizon_us
                .load(Ordering::Acquire),
            5_000
        );

        // Coarse timer on pure TCP also uses the widened 5 ms horizon.
        shard
            .connections
            .get_mut(&1)
            .unwrap()
            .streams
            .remove::<PendingUdpTunnel>(&4);
        schedule_boundary_packets(shard.connections.get_mut(&1).unwrap());
        shard
            .drive_connections_with_clock(&[1], &mut out, &mut batch, PacingTimer::Coarse, || {
                fixed_now
            })
            .await;
        assert_eq!(
            recv_udp(&peer_rx, 4),
            vec![
                b"due-now".to_vec(),
                b"at-1ms".to_vec(),
                b"past-1ms".to_vec(),
                b"at-5ms".to_vec(),
            ]
        );
        assert_eq!(shard.connections.get(&1).unwrap().deferred_send.len(), 1);
        assert_eq!(
            shard.connections.get(&1).unwrap().deferred_send.deadline(),
            Some(fixed_now + Duration::from_micros(5_001))
        );

        // Unauthenticated connections never widen past the 1 ms pacing horizon.
        shard.connections.get_mut(&1).unwrap().first_auth_deadline =
            Some(Instant::now() + Duration::from_secs(10));
        schedule_boundary_packets(shard.connections.get_mut(&1).unwrap());
        shard
            .drive_connections_with_clock(&[1], &mut out, &mut batch, PacingTimer::Coarse, || {
                fixed_now
            })
            .await;
        assert_eq!(
            recv_udp(&peer_rx, 2),
            vec![b"due-now".to_vec(), b"at-1ms".to_vec()]
        );
        assert_eq!(shard.connections.get(&1).unwrap().deferred_send.len(), 3);
        assert_eq!(
            shard.connections.get(&1).unwrap().deferred_send.deadline(),
            Some(fixed_now + Duration::from_micros(1_001))
        );
    }

    #[tokio::test]
    async fn select_tokio_wakeup_counts_pacing_only_when_deferred_deadline_wins() {
        let mut server = bind_test_server("shard-tokio-wakeup-classification").await;
        let shard = &mut server.shards[0];

        let (_pipe, mut client) = established_client();
        client.index = 1;
        client.streams.insert(0, PendingTcpTunnel::staging(0));
        let quic_timeout = client
            .quic
            .timeout_instant()
            .expect("established QUIC connection has idle timeout");
        let far_idle = quic_timeout + Duration::from_secs(60);
        let addr: SocketAddr = "127.0.0.1:50001".parse().unwrap();

        // 1. Deferred packet earlier than QUIC/auth deadlines -> pacing + precise wakeup.
        let deferred_early = quic_timeout - Duration::from_secs(5);
        client.deferred_send.schedule(
            b"early",
            quiche::SendInfo {
                from: addr,
                to: addr,
                at: deferred_early,
            },
        );
        shard.connections.insert(1, client);
        Shard::reschedule(shard.connections.get_mut(&1).unwrap(), &mut shard.timers);
        let wakeup = shard.select_tokio_wakeup(far_idle, None);
        assert_eq!(wakeup.deadline, deferred_early);
        assert!(wakeup.is_pacing);
        assert!(wakeup.precise);

        // 2. QUIC timeout earlier than pending deferred packet -> NOT a pacing wakeup.
        let client = shard.connections.get_mut(&1).unwrap();
        client.deferred_send.discard();
        let deferred_late = quic_timeout + Duration::from_secs(5);
        client.deferred_send.schedule(
            b"late",
            quiche::SendInfo {
                from: addr,
                to: addr,
                at: deferred_late,
            },
        );
        Shard::reschedule(client, &mut shard.timers);
        let wakeup = shard.select_tokio_wakeup(far_idle, None);
        assert_eq!(wakeup.deadline, quic_timeout);
        assert!(!wakeup.is_pacing);
        assert!(!wakeup.precise);

        // 3. First-auth deadline earlier than deferred packet -> NOT a pacing wakeup.
        let client = shard.connections.get_mut(&1).unwrap();
        let auth_early = quic_timeout - Duration::from_secs(10);
        client.first_auth_deadline = Some(auth_early);
        Shard::reschedule(client, &mut shard.timers);
        let wakeup = shard.select_tokio_wakeup(far_idle, None);
        assert_eq!(wakeup.deadline, auth_early);
        assert!(!wakeup.is_pacing);
        assert!(!wakeup.precise);

        // 4. Unauthenticated deferred packet earlier than auth/QUIC -> pacing, NOT precise.
        let client = shard.connections.get_mut(&1).unwrap();
        client.first_auth_deadline = Some(quic_timeout + Duration::from_secs(10));
        client.deferred_send.discard();
        client.deferred_send.schedule(
            b"unauth-early",
            quiche::SendInfo {
                from: addr,
                to: addr,
                at: deferred_early,
            },
        );
        Shard::reschedule(client, &mut shard.timers);
        let wakeup = shard.select_tokio_wakeup(far_idle, None);
        assert_eq!(wakeup.deadline, deferred_early);
        assert!(wakeup.is_pacing);
        assert!(!wakeup.precise);

        // 5. Idle sweep or drain deadline earlier than deferred packet -> NOT a pacing wakeup.
        let client = shard.connections.get_mut(&1).unwrap();
        client.first_auth_deadline = None;
        Shard::reschedule(client, &mut shard.timers);
        let earlier_idle = deferred_early - Duration::from_secs(1);
        let wakeup = shard.select_tokio_wakeup(earlier_idle, None);
        assert_eq!(wakeup.deadline, earlier_idle);
        assert!(!wakeup.is_pacing);
        assert!(!wakeup.precise);

        let earlier_drain = deferred_early - Duration::from_secs(2);
        let wakeup = shard.select_tokio_wakeup(far_idle, Some(earlier_drain));
        assert_eq!(wakeup.deadline, earlier_drain);
        assert!(!wakeup.is_pacing);
        assert!(!wakeup.precise);
    }

    #[tokio::test]
    async fn migrated_verified_path_caps_multi_datagram_coalescing_and_fallback() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        // Pure helper check for BufferTooShort fallback bound: even when path max_packet_size
        // < verified_outer_mtu < MAX_DATAGRAM_SIZE, fallback_cap never widens to MAX_DATAGRAM_SIZE.
        assert_eq!(
            crate::tunnel::ip_mtu::effective_quic_write_caps(
                1000,
                1000,
                MAX_DATAGRAM_SIZE,
                crate::tunnel::ip_mtu::PathMtuValidation::MigratedVerified {
                    verified_inner_mtu: 1280,
                    verified_outer_mtu: 1326,
                },
                None,
            ),
            crate::tunnel::ip_mtu::QuicWriteCaps {
                write_cap: 1000,
                fallback_cap: 1326,
            }
        );

        let dir = crate::test_support::TempDir::new("shard-output-migrated-burst-cap");
        let (cert, key, _) =
            crate::test_support::write_ec_identity(dir.path(), "server", Some("localhost"), true);
        let mut srv_cfg = crate::config::ServerConfig::default();
        srv_cfg.tls.cert_path = cert;
        srv_cfg.tls.key_path = key;
        srv_cfg.listeners[0].listen_addr = "127.0.0.1:0".parse().unwrap();
        srv_cfg.listeners[0].shards = 1;
        srv_cfg.listeners[0].auth.enabled = false;
        srv_cfg.ip_proxy.enabled = false;
        srv_cfg.quic.enable_io_uring = false;
        srv_cfg.quic.enable_udp_gso = false;
        srv_cfg.quic.discover_pmtu = true;
        srv_cfg.quic.max_datagram_size = 1450;
        let mut server = crate::server::Server::bind(srv_cfg).await.unwrap();
        let server_addr = server.listen_addrs()[0];

        // Spawn a strict 1350-byte UDP relay between client peer2 and shard socket.
        let relay = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        relay
            .set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        let relay_addr = relay.local_addr().unwrap();
        let peer_rx = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        peer_rx.set_nonblocking(true).unwrap();
        let peer_rx_addr = peer_rx.local_addr().unwrap();
        let oversized_sends = Arc::new(AtomicUsize::new(0));
        let max_seen_udp = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let oversized_flag = Arc::clone(&oversized_sends);
        let max_seen_flag = Arc::clone(&max_seen_udp);
        let relay_thread = std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while !stop_flag.load(Ordering::Relaxed) {
                if let Ok((len, src)) = relay.recv_from(&mut buf) {
                    max_seen_flag.fetch_max(len, Ordering::AcqRel);
                    if len > 1350 && src == server_addr {
                        oversized_flag.fetch_add(1, Ordering::AcqRel);
                    } else if src == server_addr {
                        let _ = relay.send_to(&buf[..len], peer_rx_addr);
                    }
                }
            }
        });

        // Build a 1450-byte quiche client/server pair with generous DATAGRAM queues.
        let id_dir = crate::test_support::TempDir::new("shard-output-migrated-pair");
        let (pcert, pkey, _) = crate::test_support::write_ec_identity(
            id_dir.path(),
            "server",
            Some("localhost"),
            true,
        );
        let mut server_cfg = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
        server_cfg
            .load_cert_chain_from_pem_file(pcert.to_str().unwrap())
            .unwrap();
        server_cfg
            .load_priv_key_from_pem_file(pkey.to_str().unwrap())
            .unwrap();
        server_cfg
            .set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
            .unwrap();
        server_cfg.enable_dgram(true, 64, 64);
        server_cfg.discover_pmtu(true);
        server_cfg.set_max_recv_udp_payload_size(1450);
        server_cfg.set_max_send_udp_payload_size(1450);
        server_cfg.set_active_connection_id_limit(4);
        server_cfg.set_initial_max_data(1_000_000);
        server_cfg.set_initial_max_stream_data_bidi_local(1_000_000);
        server_cfg.set_initial_max_stream_data_bidi_remote(1_000_000);
        server_cfg.set_initial_max_stream_data_uni(1_000_000);
        server_cfg.set_initial_max_streams_bidi(16);
        server_cfg.set_initial_max_streams_uni(16);

        let mut client_cfg = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
        client_cfg.verify_peer(false);
        client_cfg
            .set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
            .unwrap();
        client_cfg.enable_dgram(true, 64, 64);
        client_cfg.set_max_recv_udp_payload_size(1450);
        client_cfg.set_max_send_udp_payload_size(1200);
        client_cfg.set_active_connection_id_limit(4);
        client_cfg.set_initial_max_data(1_000_000);
        client_cfg.set_initial_max_stream_data_bidi_local(1_000_000);
        client_cfg.set_initial_max_stream_data_bidi_remote(1_000_000);
        client_cfg.set_initial_max_stream_data_uni(1_000_000);
        client_cfg.set_initial_max_streams_bidi(16);
        client_cfg.set_initial_max_streams_uni(16);

        let peer1: SocketAddr = "192.0.2.20:40000".parse().unwrap();
        let scid = [0x61; CONN_ID_LEN];
        let mut quic_srv = quiche::accept_with_buf_factory(
            &quiche::ConnectionId::from_ref(&scid),
            None,
            server_addr,
            peer1,
            &mut server_cfg,
        )
        .unwrap();
        let mut quic_cli = quiche::connect(
            Some("localhost"),
            &quiche::ConnectionId::from_ref(&[0x62; CONN_ID_LEN]),
            peer1,
            server_addr,
            &mut client_cfg,
        )
        .unwrap();

        let mut tmp = [0u8; 2048];
        for _ in 0..8 {
            while let Ok((len, si)) = quic_cli.send(&mut tmp) {
                let _ = quic_srv.recv(
                    &mut tmp[..len],
                    quiche::RecvInfo {
                        from: si.from,
                        to: si.to,
                    },
                );
            }
            while let Ok((len, si)) = quic_srv.send(&mut tmp) {
                let _ = quic_cli.recv(
                    &mut tmp[..len],
                    quiche::RecvInfo {
                        from: si.from,
                        to: si.to,
                    },
                );
            }
            if quic_srv.is_established() && quic_cli.is_established() {
                break;
            }
        }
        assert!(quic_srv.is_established() && quic_cli.is_established());

        let metrics = Metrics::new(false)
            .register_listener(server_addr, "http3", "none", 1, false, false)
            .remove(0);
        let mut conn = ClientConnection::new(
            quic_srv,
            7,
            metrics,
            SourceAdmissionLimiter::new(4)
                .try_acquire(peer1.ip())
                .unwrap(),
            scid,
            ResolverBudget::default().connection(),
        );
        conn.quic
            .new_scid(
                &quiche::ConnectionId::from_ref(&[0x63; CONN_ID_LEN]),
                1,
                false,
            )
            .unwrap();
        quic_cli
            .new_scid(
                &quiche::ConnectionId::from_ref(&[0x64; CONN_ID_LEN]),
                2,
                false,
            )
            .unwrap();
        let deliver_c2s = |c: &mut ClientConnection, cli: &mut quiche::Connection| {
            let mut pkt_tmp = [0u8; 2048];
            while let Ok((len, si)) = cli.send(&mut pkt_tmp) {
                let _ = c.quic.recv(
                    &mut pkt_tmp[..len],
                    quiche::RecvInfo {
                        from: si.from,
                        to: si.to,
                    },
                );
            }
        };
        let drain_s2c_raw = |c: &mut ClientConnection, cli: &mut quiche::Connection| {
            let mut pkt_tmp = [0u8; 2048];
            while let Ok((len, si)) = c.quic.send(&mut pkt_tmp) {
                let _ = cli.recv(
                    &mut pkt_tmp[..len],
                    quiche::RecvInfo {
                        from: si.from,
                        to: si.to,
                    },
                );
            }
        };
        for _ in 0..2 {
            drain_s2c_raw(&mut conn, &mut quic_cli);
            deliver_c2s(&mut conn, &mut quic_cli);
        }

        // Probe a second path while the validated original path is still active.
        // A 340-byte first flight leaves a 1020-byte amplification budget. The
        // peer's reply validates reachability, but a second challenge is needed
        // to validate the minimum MTU (quiche's ValidatingMTU state).
        quic_cli.probe_path(relay_addr, server_addr).unwrap();
        let mut wire = [0u8; 2048];
        for (flight, expected_len) in [(340, 1020), (1200, 1200)] {
            while let Ok((len, info)) = quic_cli.send(&mut wire[..flight]) {
                conn.quic
                    .recv(
                        &mut wire[..len],
                        quiche::RecvInfo {
                            from: info.from,
                            to: info.to,
                        },
                    )
                    .unwrap();
            }
            assert!(
                !conn
                    .quic
                    .is_path_validated(server_addr, relay_addr)
                    .unwrap()
            );
            let caps = conn.quic_write_caps(true, 1450, MAX_DATAGRAM_SIZE);
            assert_eq!((caps.write_cap, caps.fallback_cap), (1200, 1200));
            let mut challenge = None;
            while let Ok((len, info)) = conn.quic.send(&mut wire[..caps.write_cap]) {
                if info.to == relay_addr {
                    challenge = Some(len);
                }
                quic_cli
                    .recv(
                        &mut wire[..len],
                        quiche::RecvInfo {
                            from: info.from,
                            to: info.to,
                        },
                    )
                    .unwrap();
            }
            assert_eq!(challenge, Some(expected_len));
        }
        deliver_c2s(&mut conn, &mut quic_cli);
        assert!(
            conn.quic
                .is_path_validated(server_addr, relay_addr)
                .unwrap()
        );
        assert_eq!(
            conn.quic_write_caps(true, 1450, MAX_DATAGRAM_SIZE)
                .write_cap,
            1450
        );

        // Migrate client to `relay_addr` so the server switches to Path 1 without native Pmtud.
        quic_cli.migrate(relay_addr, server_addr).unwrap();
        let _ = quic_cli.probe_path(relay_addr, server_addr);
        let _ = quic_cli.send_ack_eliciting();
        for _ in 0..4 {
            deliver_c2s(&mut conn, &mut quic_cli);
            drain_s2c_raw(&mut conn, &mut quic_cli);
        }
        assert_eq!(
            conn.quic
                .path_stats()
                .find(|p| p.active)
                .map(|p| p.peer_addr),
            Some(relay_addr)
        );
        // Drain any remaining PATH_RESPONSE/control packets cleanly before queueing test frames.
        let _ = quic_cli.send_ack_eliciting();
        deliver_c2s(&mut conn, &mut quic_cli);
        drain_s2c_raw(&mut conn, &mut quic_cli);
        deliver_c2s(&mut conn, &mut quic_cli);
        // Ensure a pre-migration oversized queued DATAGRAM is purged on path activation.
        conn.quic.dgram_send(&vec![0xaa; 1400]).unwrap();
        conn.sync_migrated_path_probe();
        assert_eq!(conn.quic.dgram_send_queue_len(), 0);
        assert_eq!(
            conn.quic_write_caps(true, 1450, MAX_DATAGRAM_SIZE),
            crate::tunnel::ip_mtu::QuicWriteCaps {
                write_cap: 1200,
                fallback_cap: 1200,
            }
        );

        // Two ordinary DATAGRAMs fit together under the probe allowance but
        // exceed 1200 bytes. A competing STREAM can also precede the probe.
        let ordinary = DatagramHeader::new(4).unwrap();
        for seq in 0..2 {
            conn.quic
                .dgram_send_buf(ordinary.encode_bytes(&[seq; 610]))
                .unwrap();
        }
        conn.quic.stream_send(3, &[0x5a; 1800], true).unwrap();

        let shard = &mut server.shards[0];
        shard.connections.insert(7, conn);

        // Queue the independent >= 1280-byte probe and verify Shard::drive_connections_with_clock
        // allows the probe past 1200 B while capping ordinary migrated packets at verified_outer_mtu.
        let t0 = Instant::now();
        shard
            .connections
            .get_mut(&7)
            .unwrap()
            .ensure_migrated_path_probe(0, 3, t0);
        let queued_caps =
            shard
                .connections
                .get(&7)
                .unwrap()
                .quic_write_caps(true, 1450, MAX_DATAGRAM_SIZE);
        assert_eq!(
            (queued_caps.write_cap, queued_caps.fallback_cap),
            (1200, 1200)
        );

        let mut out = vec![0u8; MAX_DATAGRAM_SIZE];
        let mut batch = SendPacketBatch::new();
        let mut now = t0;
        let drain_deadline = Instant::now() + Duration::from_secs(2);
        loop {
            now = shard
                .connections
                .get(&7)
                .and_then(|c| c.deferred_send.deadline())
                .map_or_else(
                    || now.max(Instant::now()),
                    |deadline| deadline.max(now).max(Instant::now()),
                );
            shard
                .drive_connections_with_clock(
                    &[7],
                    &mut out,
                    &mut batch,
                    PacingTimer::Precise,
                    || now,
                )
                .await;
            let conn = shard.connections.get(&7).unwrap();
            if conn.quic.dgram_send_queue_len() == 0 && conn.deferred_send.deadline().is_none() {
                break;
            }
            assert!(
                Instant::now() < drain_deadline,
                "timed out draining deferred_send before migrated probe"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(
            shard
                .connections
                .get(&7)
                .unwrap()
                .quic_write_caps(true, 1450, MAX_DATAGRAM_SIZE),
            crate::tunnel::ip_mtu::QuicWriteCaps {
                write_cap: 1200,
                fallback_cap: 1200,
            },
            "once probe moves InFlight, ordinary send cap must return to 1200 B immediately"
        );

        // Decode each packet separately so that only a packet actually
        // carrying the independent probe may exceed the baseline.
        let mut ordinary_seen = 0;
        let mut probe_seen = false;
        let mut pkt_buf = [0u8; 4096];
        let deadline = Instant::now() + Duration::from_secs(2);
        while !probe_seen && Instant::now() < deadline {
            let Ok((len, _)) = peer_rx.recv_from(&mut pkt_buf) else {
                std::thread::sleep(Duration::from_millis(1));
                continue;
            };
            quic_cli
                .recv(
                    &mut pkt_buf[..len],
                    quiche::RecvInfo {
                        from: server_addr,
                        to: relay_addr,
                    },
                )
                .unwrap();
            while let Ok(n) = quic_cli.dgram_recv(&mut wire) {
                let frame = crate::datagram::decode_ref(&wire[..n]).unwrap();
                if frame.context_id == crate::tunnel::ip_mtu::MIGRATED_PROBE_CONTEXT_ID {
                    assert_eq!(ordinary_seen, 2);
                    probe_seen = true;
                } else {
                    assert_eq!(frame.payload, &[ordinary_seen; 610]);
                    ordinary_seen += 1;
                }
            }
            assert!(
                len <= 1200 || probe_seen,
                "ordinary UDP packet was {len} bytes"
            );
        }
        assert!(probe_seen);
        deliver_c2s(shard.connections.get_mut(&7).unwrap(), &mut quic_cli);
        assert!(
            shard
                .connections
                .get_mut(&7)
                .unwrap()
                .poll_migrated_path_probe(
                    3,
                    Duration::from_secs(5),
                    now.max(Instant::now()) + Duration::from_millis(50),
                )
        );
        let crate::connection::migrated_probe::MigratedValidationState::Verified {
            verified_inner_mtu,
            verified_outer_mtu,
        } = shard
            .connections
            .get(&7)
            .unwrap()
            .migrated_path_probe
            .validation_for(Some((server_addr, relay_addr)))
        else {
            panic!("expected MigratedVerified after probe ACK");
        };
        assert_eq!(verified_inner_mtu, 1280);
        assert!(
            (1320..=1340).contains(&verified_outer_mtu),
            "unexpected verified_outer_mtu={verified_outer_mtu}"
        );
        assert_eq!(
            shard
                .connections
                .get(&7)
                .unwrap()
                .quic_write_caps(true, 1450, MAX_DATAGRAM_SIZE),
            crate::tunnel::ip_mtu::QuicWriteCaps {
                write_cap: verified_outer_mtu,
                fallback_cap: verified_outer_mtu,
            }
        );

        // Queue 16 consecutive 690-byte HTTP/3 datagrams (2B header + 688B IPv6/UDP packet = 640B payload)
        // plus one maximum 1280-byte IPv6 packet (1282B H3 datagram). Without the outer UDP cap, quiche
        // coalesces two 690-byte DATAGRAMs into a 1424-byte UDP packet exceeding the 1350-byte path.
        let hdr = DatagramHeader::new(0).unwrap();
        for seq in 0..16u8 {
            let mut inner = vec![0u8; 688];
            inner[0] = 0x60;
            inner[48] = seq;
            shard
                .connections
                .get_mut(&7)
                .unwrap()
                .quic
                .dgram_send_buf(hdr.encode_bytes(&inner))
                .unwrap();
        }
        let mut full_v6 = vec![0u8; 1280];
        full_v6[0] = 0x60;
        full_v6[48] = 0xff;
        shard
            .connections
            .get_mut(&7)
            .unwrap()
            .quic
            .dgram_send_buf(hdr.encode_bytes(&full_v6))
            .unwrap();

        let mut received_burst = [false; 16];
        let mut received_1280 = false;
        let mut dgram_buf = [0u8; 2048];
        for _ in 0..32 {
            let step = (now + Duration::from_millis(5)).max(Instant::now());
            now = shard
                .connections
                .get(&7)
                .and_then(|c| c.deferred_send.deadline())
                .map_or(step, |deadline| deadline.max(step));
            deliver_c2s(shard.connections.get_mut(&7).unwrap(), &mut quic_cli);
            shard
                .drive_connections_with_clock(
                    &[7],
                    &mut out,
                    &mut batch,
                    PacingTimer::Precise,
                    || now,
                )
                .await;
            std::thread::sleep(Duration::from_millis(5));
            while let Ok((len, _)) = peer_rx.recv_from(&mut pkt_buf) {
                assert!(
                    len <= verified_outer_mtu,
                    "coalesced UDP packet len={len} exceeded verified_outer_mtu={verified_outer_mtu}"
                );
                let _ = quic_cli.recv(
                    &mut pkt_buf[..len],
                    quiche::RecvInfo {
                        from: server_addr,
                        to: relay_addr,
                    },
                );
            }
            while let Ok(dlen) = quic_cli.dgram_recv(&mut dgram_buf) {
                if let Ok(dec) = crate::datagram::decode_ref(&dgram_buf[..dlen])
                    && dec.stream_id == 0
                    && dec.context_id == 0
                {
                    if dec.payload.len() == 688 {
                        let seq = usize::from(dec.payload[48]);
                        if seq < 16 {
                            received_burst[seq] = true;
                        }
                    } else if dec.payload.len() == 1280 && dec.payload[48] == 0xff {
                        received_1280 = true;
                    }
                }
            }
            if received_burst.iter().all(|&seen| seen) && received_1280 {
                break;
            }
        }

        stop.store(true, Ordering::Relaxed);
        relay_thread.join().unwrap();

        assert_eq!(
            oversized_sends.load(Ordering::Acquire),
            0,
            "server must never emit >1350B UDP packets on migrated verified path (max seen={})",
            max_seen_udp.load(Ordering::Acquire)
        );
        assert!(
            max_seen_udp.load(Ordering::Acquire) <= verified_outer_mtu,
            "max UDP wire packet {} exceeded verified_outer_mtu={verified_outer_mtu}",
            max_seen_udp.load(Ordering::Acquire)
        );
        assert!(
            received_burst.iter().all(|&seen| seen),
            "expected all 16 burst datagrams delivered: {received_burst:?}"
        );
        assert!(received_1280, "expected 1280-byte IPv6 datagram delivered");
    }
}
