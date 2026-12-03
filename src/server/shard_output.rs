//! HTTP/3 shard output operations.

use super::*;
use crate::tunnel::tcp::PendingTcpTunnel;
use crate::tunnel::tcp::TcpTunnel;
use crate::tunnel::udp::UdpTunnel;

const MAX_READY_BATCH_CONNECTIONS: usize = 8;

/// Cap per-quantum UDP GSO coalescing on `io_uring` native-datagram
/// connections so combined QUIC+target rounds do not emit 32-segment
/// unpaced super-packets that burst-lock interactive datagram peers.
/// Bulk TCP/stream connections retain the full `quiche` send quantum.
#[cfg(target_os = "linux")]
const MAX_URING_UDP_GSO_SEGMENTS: usize = 8;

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

    /// Drive the connections with work pending: handle timers, flush outgoing
    /// packets, and queue each one's next wakeup.
    pub(super) async fn drive_connections(
        &mut self,
        dirty: &[u64],
        out: &mut [u8],
        batch: &mut SendPacketBatch,
    ) {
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
            } else if let Some(h3) = client.h3.as_mut() {
                client.pending_error_responses.retry(h3, &mut client.quic);
            }
            client.flush_capsule_output();

            // Build at most one congestion-control send quantum at a time.
            // Linux can collapse equal-sized packets into one GSO aggregate;
            // remaining messages are still emitted by one sendmmsg syscall.
            loop {
                let queued_before = batch.packet_count();
                batch.start_group();
                let max_packet_size = client.quic.max_send_udp_payload_size();
                let write_cap = max_packet_size
                    .max(max_datagram_size)
                    .min(MAX_DATAGRAM_SIZE);
                let send_quantum = client
                    .quic
                    .send_quantum()
                    .max(max_packet_size)
                    .min(MAX_DATAGRAM_SIZE);
                let mut generated_bytes = 0;
                let mut quiche_done = false;
                let mut pacing_blocked = false;
                let mut quantum_now: Option<Instant> = None;

                // `quiche::Connection::send()` serializes and accounts a
                // packet before returning its desired release time. Resume a
                // group retained by the previous loop once its first packet
                // is due. Release up to one timer tick ahead to batch sends.
                if let Some(deadline) = client.deferred_send.deadline() {
                    let now = *quantum_now.get_or_insert_with(Instant::now);
                    if deadline > now {
                        break;
                    }
                    let release_horizon = now + crate::connection::PACING_HORIZON;
                    while let Some((packet, send_info)) =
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
                    // A shared batch retains at most one datagram beyond
                    // this byte limit, even with larger configured packets.
                    && (queued_before == 0 || batch.byte_count() < MAX_DATAGRAM_SIZE)
                    && generated_bytes < send_quantum
                    && client.deferred_send.has_capacity(max_packet_size)
                {
                    let quic = &mut client.quic;
                    let deferred = &mut client.deferred_send;
                    let mut handle_packet = |packet: &[u8], send_info: quiche::SendInfo| -> bool {
                        // Serialize a bounded group ahead of its release time.
                        // Packets within one timer tick can share this send; later
                        // packets remain bounded in the deferred queue.
                        let immediate = deferred.len() == 0 && {
                            let cached = *quantum_now.get_or_insert_with(Instant::now);
                            crate::connection::within_pacing_horizon(cached, send_info.at) || {
                                let fresh = Instant::now();
                                quantum_now = Some(fresh);
                                crate::connection::within_pacing_horizon(fresh, send_info.at)
                            }
                        };
                        if immediate {
                            true
                        } else {
                            deferred.schedule(packet, send_info);
                            if !deferred.can_prefetch() {
                                pacing_blocked = true;
                            }
                            false
                        }
                    };

                    let write = match batch.try_write_in_place(
                        write_cap,
                        socket.udp_gso_enabled(),
                        send_quantum,
                        |buf| quic.send(buf),
                        |packet, send_info| handle_packet(packet, send_info),
                    ) {
                        Ok((write, _accepted)) => write,
                        Err(quiche::Error::BufferTooShort) if write_cap < MAX_DATAGRAM_SIZE => {
                            let (write, send_info) = match quic.send(out) {
                                Ok(v) => v,
                                Err(quiche::Error::Done) => {
                                    quiche_done = true;
                                    break;
                                }
                                Err(e) => {
                                    error!(%e, "quiche send error");
                                    quic.close(false, 0x1, b"send error").ok();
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
                            quiche_done = true;
                            break;
                        }
                    };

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
                    && batch.byte_count() < MAX_DATAGRAM_SIZE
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
    #[cfg(target_os = "linux")]
    pub(super) fn drive_connections_uring(
        &mut self,
        dirty: &[u64],
        out: &mut [u8],
        uring: &mut crate::net::quic_uring::ShardUring,
        std_socket: &std::net::UdpSocket,
    ) {
        let connections = &mut self.connections;
        let timers = &mut self.timers;
        let metrics = &self.metrics;
        let max_datagram_size = self.max_datagram_size;
        let share_ready = dirty.len() > 1;
        let mut batch_packets = 0usize;
        let mut batch_bytes = 0usize;

        for (position, index) in dirty.iter().enumerate() {
            if share_ready
                && position.is_multiple_of(MAX_READY_BATCH_CONNECTIONS)
                && batch_packets > 0
            {
                uring.finish_quic_group(std_socket, metrics);
                if uring.pending_sqes() > 0 {
                    let _ = uring.submit();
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
            } else if let Some(h3) = client.h3.as_mut() {
                client.pending_error_responses.retry(h3, &mut client.quic);
            }
            client.flush_capsule_output();

            loop {
                let queued_before = batch_packets;
                uring.start_quic_group(std_socket, metrics);
                let max_packet_size = client.quic.max_send_udp_payload_size();
                let write_cap = max_packet_size
                    .max(max_datagram_size)
                    .min(MAX_DATAGRAM_SIZE);
                let cap_udp_gso_burst = uring.udp_gso_enabled() && udp_datagram_only;
                let max_quantum_packets = if cap_udp_gso_burst {
                    MAX_URING_UDP_GSO_SEGMENTS
                } else {
                    MAX_BATCH_PACKETS
                };
                let mut send_quantum = client
                    .quic
                    .send_quantum()
                    .max(max_packet_size)
                    .min(MAX_DATAGRAM_SIZE);
                if cap_udp_gso_burst {
                    send_quantum = send_quantum
                        .min(max_packet_size.saturating_mul(MAX_URING_UDP_GSO_SEGMENTS));
                }
                let mut generated_bytes = 0;
                let mut quiche_done = false;
                let mut pacing_blocked = false;
                let mut quantum_now: Option<Instant> = None;

                if let Some(deadline) = client.deferred_send.deadline() {
                    let now = *quantum_now.get_or_insert_with(Instant::now);
                    if deadline > now {
                        break;
                    }
                    let release_horizon = now + crate::connection::PACING_HORIZON;
                    while let Some((packet, send_info)) =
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
                    && (queued_before == 0 || batch_bytes < MAX_DATAGRAM_SIZE)
                    && generated_bytes < send_quantum
                    && client.deferred_send.has_capacity(max_packet_size)
                {
                    let quic = &mut client.quic;
                    let deferred = &mut client.deferred_send;
                    let mut handle_packet = |packet: &[u8], send_info: quiche::SendInfo| -> bool {
                        let immediate = deferred.len() == 0 && {
                            let cached = *quantum_now.get_or_insert_with(Instant::now);
                            crate::connection::within_pacing_horizon(cached, send_info.at) || {
                                let fresh = Instant::now();
                                quantum_now = Some(fresh);
                                crate::connection::within_pacing_horizon(fresh, send_info.at)
                            }
                        };
                        if immediate {
                            true
                        } else {
                            deferred.schedule(packet, send_info);
                            if !deferred.can_prefetch() {
                                pacing_blocked = true;
                            }
                            false
                        }
                    };

                    let write = match uring.try_write_quic_in_place(
                        write_cap,
                        send_quantum,
                        true,
                        std_socket,
                        metrics,
                        |buf| quic.send(buf),
                        |packet, send_info| handle_packet(packet, send_info),
                    ) {
                        Ok((write, accepted)) => {
                            if accepted {
                                batch_packets += 1;
                                batch_bytes += write;
                            }
                            write
                        }
                        Err(quiche::Error::BufferTooShort) if write_cap < MAX_DATAGRAM_SIZE => {
                            let (write, send_info) = match quic.send(out) {
                                Ok(v) => v,
                                Err(quiche::Error::Done) => {
                                    quiche_done = true;
                                    break;
                                }
                                Err(e) => {
                                    error!(%e, "quiche send error");
                                    quic.close(false, 0x1, b"send error").ok();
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
                            quiche_done = true;
                            break;
                        }
                    };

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
                    && batch_bytes < MAX_DATAGRAM_SIZE
                {
                    break;
                }
                uring.finish_quic_group(std_socket, metrics);
                batch_packets = 0;
                batch_bytes = 0;
                if quiche_done || pacing_blocked || deferred {
                    break;
                }
                let _ = uring.submit();
            }

            Self::reschedule(client, timers);
            client.sync_metrics();
        }
        if batch_packets > 0 {
            uring.finish_quic_group(std_socket, metrics);
        }
    }
}
