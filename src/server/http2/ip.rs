//! CONNECT-IP relay over DATAGRAM capsules and the shared Linux TUN.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use h2::Reason;
use h2::server::SendResponse;
use http::{Response, StatusCode};
use tokio::sync::{OwnedSemaphorePermit, mpsc};
use tracing::{debug, info, warn};

use super::super::tun_dispatch::{
    IpLeaseError, lease_ip_addresses_for_scope, prepare_ip_setup_capsules,
    validate_client_ip_packet, validate_tun_ip_packet,
};
use super::ConnectionContext;
use super::request::CAPSULE_PROTOCOL;
use super::support::{
    Activity, CapsuleSlabPool, TunnelMetricsGuard, send_data, send_error, wait_until_idle,
};
use crate::capsule::decoder::DecodeError;
use crate::capsule::ip::{AddressRequests, IpCapsules, MAX_ADDRESS_REQUEST_IDS};
use crate::capsule::{CapsuleFrame, encoder};
use crate::client_identity::ClientIdentity;
use crate::metrics::TunnelProtocol;
use crate::routing::{Http2TunRoute, RouteTarget, TunnelOwner};
use crate::tun::TunSendBatch;
use crate::tunnel::ip_scope::ConnectIpScope;
use crate::varint;

const MAX_TUN_QUEUE_PACKETS: usize = 256;
const RESPONSE_BATCH_SIZE: usize = 64 * 1024;
// Every nonempty request consumes at least one of 1,024 lifetime IDs.
// One response costs <=26 bytes per ID, <=26 bytes for the two leased host
// addresses, and <=9 framing bytes. All lifetime replies therefore total less
// than 64 KiB, plus bounded channel overhead. Allow a complete valid burst
// without requiring the writer to be polled between input capsules.
const MAX_CONTROL_RESPONSES: usize = MAX_ADDRESS_REQUEST_IDS;

/// CONNECT-IP has two HTTP/2 wire shapes in active use.
///
/// RFC 9484 uses Extended CONNECT and keeps Context ID zero in each DATAGRAM
/// capsule. The legacy HTTP/2 format uses a regular
/// CONNECT plus `cf-connect-proto`, and removes the zero byte from capsule
/// values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum IpCapsuleMode {
    Standard,
    ContextFree,
}

impl IpCapsuleMode {
    fn decode_packet(self, payload: &[u8]) -> anyhow::Result<Option<&[u8]>> {
        match self {
            Self::ContextFree => Ok(Some(payload)),
            Self::Standard => {
                let (context_id, context_len) = varint::decode(payload)
                    .map_err(|_| anyhow::anyhow!("DATAGRAM capsule has no Context ID"))?;
                if context_id == 0 {
                    Ok(Some(&payload[context_len..]))
                } else {
                    Ok(None)
                }
            }
        }
    }

    fn encode_packet(self, packet: &[u8], output: &mut impl bytes::BufMut) {
        match self {
            Self::Standard => encoder::encode_datagram_context_zero(packet, output),
            Self::ContextFree => encoder::encode_datagram(packet, output),
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn serve(
    connection_index: u64,
    stream_id: u32,
    mut body: h2::RecvStream,
    mut respond: SendResponse<Bytes>,
    context: ConnectionContext,
    authenticated_identity: Option<Arc<ClientIdentity>>,
    capsule_mode: IpCapsuleMode,
    scope: ConnectIpScope,
    _tunnel_slot: OwnedSemaphorePermit,
) -> anyhow::Result<()> {
    let stream_id = u64::from(stream_id);
    let (addresses, pinned) = match lease_ip_addresses_for_scope(
        &context.shared,
        authenticated_identity.as_deref(),
        scope,
        &context.shared.ip_policy,
    ) {
        Ok(leased) => leased,
        Err(IpLeaseError::PinnedConflict(error)) => {
            let name = authenticated_identity
                .as_deref()
                .map_or("<unknown>", |identity| identity.name.as_str());
            warn!(
                stream_id,
                client = %name,
                %error,
                "cannot attach HTTP/2 IP tunnel to fixed addresses"
            );
            send_error(&mut respond, StatusCode::SERVICE_UNAVAILABLE)?;
            return Ok(());
        }
        Err(IpLeaseError::PoolExhausted) => {
            warn!(stream_id, "address pool exhausted for HTTP/2 IP tunnel");
            send_error(&mut respond, StatusCode::SERVICE_UNAVAILABLE)?;
            return Ok(());
        }
    };

    let setup_capsules =
        match prepare_ip_setup_capsules(&addresses, &scope, &context.shared.ip_policy) {
            Ok(capsules) => capsules,
            Err(error) => {
                context
                    .shared
                    .address_pool
                    .lock()
                    .expect("address pool poisoned")
                    .release_all(&addresses);
                warn!(
                    stream_id,
                    ?error,
                    "HTTP/2 CONNECT-IP setup failed route capacity check"
                );
                send_error(&mut respond, StatusCode::SERVICE_UNAVAILABLE)?;
                return Ok(());
            }
        };

    let owner = TunnelOwner {
        conn_id: connection_index,
        stream_id,
    };
    let max_ip_packet = context
        .config
        .ip_proxy
        .tun_mtu
        .min(context.config.http2.max_datagram_size);
    // Bound queued TUN data by the H2 stream's configured send-buffer budget,
    // not by a fixed packet count that could become tens of megabytes at a
    // jumbo MTU. One slot is retained even when one packet exceeds the budget.
    let return_queue_capacity = (context.config.http2.max_send_buffer_size / max_ip_packet.max(1))
        .clamp(1, MAX_TUN_QUEUE_PACKETS);
    let (return_sender, mut return_packets) = mpsc::channel(return_queue_capacity);
    let route = RouteTarget::Http2 {
        owner,
        route: Arc::new(Http2TunRoute {
            sender: return_sender,
            metrics: Arc::clone(&context.metrics),
        }),
    };
    context
        .shared
        .routing_table
        .insert_targets(&addresses, &route);
    for address in &addresses {
        info!(
            stream_id,
            addr = %address,
            pinned,
            transport = "http2",
            "assigned address to IP tunnel"
        );
    }
    let _lease = Http2IpLease {
        shared: Arc::clone(&context.shared),
        owner,
        addresses: addresses.clone(),
    };

    let mut response = Response::builder().status(StatusCode::OK);
    if capsule_mode == IpCapsuleMode::Standard {
        response = response.header(CAPSULE_PROTOCOL, "?1");
    }
    let response = response.body(())?;
    let mut send = respond.send_response(response, false)?;
    // Initial control DATA is flow controlled too. A peer with a zero (or
    // insufficient) window must not retain a lease and admission slot forever
    // before the relay's inactivity timer starts. Cancellation drops the lease.
    let _metrics = TunnelMetricsGuard::new(Arc::clone(&context.metrics), TunnelProtocol::Ip);
    match tokio::time::timeout(
        Duration::from_secs(context.config.server.idle_timeout_secs),
        send_data(&mut send, Bytes::from(setup_capsules), false),
    )
    .await
    {
        Ok(result) => result?,
        Err(_) => {
            send.send_reset(Reason::CANCEL);
            return Ok(());
        }
    }

    info!(
        stream_id,
        transport = "http2",
        capsule_mode = ?capsule_mode,
        "CONNECT-IP tunnel established"
    );
    let activity = Arc::new(Activity::new());
    let idle = wait_until_idle(
        Arc::clone(&activity),
        context.config.server.ip_tunnel_idle_timeout(),
    );
    tokio::pin!(idle);

    // QUIC varints may use up to eight bytes even for Context ID zero.
    let context_bytes = if capsule_mode == IpCapsuleMode::Standard {
        8
    } else {
        0
    };
    let mut decoder = IpCapsules::new((64 * 1024).max(max_ip_packet.saturating_add(context_bytes)));
    let mut address_requests = AddressRequests::default();
    let (control_sender, mut control_receiver) = mpsc::channel(MAX_CONTROL_RESPONSES);
    let mut control_sender = Some(control_sender);
    let mut tun_send = TunSendBatch::new();
    let mut capsule_pool = CapsuleSlabPool::new();
    let mut response_capsules = BytesMut::new();

    enum Completion {
        ClientClosed,
        Idle,
    }

    // Keep the two directions independent. In particular, waiting for response
    // flow-control credit must not stop us from consuming request DATA frames:
    // Some peers put each inner TCP ACK in a small DATA frame,
    // and h2 deliberately closes a connection when too many unconsumed small
    // frames accumulate. A single select loop whose return-path arm awaited
    // `send_data` could therefore reset an otherwise healthy bulk transfer.
    let client_to_tun = async {
        let mut overflow_tun: Vec<Vec<u8>> = Vec::new();
        let has_tun = context.shared.tun.is_some();
        loop {
            let Some(chunk) = body.data().await else {
                if decoder.is_partial() {
                    anyhow::bail!("request ended with a truncated CONNECT-IP capsule");
                }
                control_sender.take();
                return Ok::<_, anyhow::Error>(());
            };
            let chunk = chunk?;
            let mut datagram_error: Option<anyhow::Error> = None;
            let mut control_error: Option<anyhow::Error> = None;
            let mut datagram_activity = false;
            let mut control_activity = false;
            overflow_tun.clear();
            let decode_result = decoder.decode_with(
                &chunk,
                |payload| {
                    let packet = match capsule_mode.decode_packet(payload) {
                        Ok(Some(packet)) => packet,
                        Ok(None) => return Ok(()),
                        Err(error) => {
                            datagram_error = Some(error);
                            return Err(DecodeError::Malformed(String::new()));
                        }
                    };
                    if packet.len() > max_ip_packet {
                        debug!(
                            stream_id,
                            packet_len = packet.len(),
                            max_ip_packet,
                            "dropping oversized HTTP/2 IP packet"
                        );
                        return Ok(());
                    }
                    if !validate_client_ip_packet(
                        packet,
                        &addresses,
                        &context.shared.ip_policy,
                        &scope,
                        stream_id,
                        "http2",
                    ) {
                        return Ok(());
                    }

                    datagram_activity = true;
                    if has_tun {
                        if !tun_send.is_full() {
                            tun_send.push(packet);
                        } else {
                            overflow_tun.push(packet.to_vec());
                        }
                    }
                    Ok(())
                },
                |frame| {
                    let CapsuleFrame::AddressRequest(requests) = frame else {
                        return Ok(());
                    };
                    let reply = address_requests.respond(&requests, &addresses)?;
                    let mut output = Vec::new();
                    encoder::encode(&reply, &mut output);
                    // Never block request consumption behind a peer that
                    // withholds response credit. Excess control output
                    // resets this stream instead of growing a retry queue.
                    if control_sender
                        .as_ref()
                        .unwrap()
                        .try_send(Bytes::from(output))
                        .is_err()
                    {
                        control_error = Some(anyhow::anyhow!("CONNECT-IP control queue full"));
                        return Err(DecodeError::Malformed(String::new()));
                    }
                    control_activity = true;
                    Ok(())
                },
            );
            if let Some(error) = datagram_error.or(control_error) {
                return Err(error);
            }
            decode_result?;
            body.flow_control().release_capacity(chunk.len())?;

            if datagram_activity || control_activity {
                activity.touch();
            }
            if let Some(tun) = &context.shared.tun {
                if !tun_send.is_empty() {
                    tun.send_batch(&mut tun_send).await?;
                }
                for packet in overflow_tun.drain(..) {
                    if tun_send.is_full() {
                        tun.send_batch(&mut tun_send).await?;
                    }
                    tun_send.push(&packet);
                }
                if !tun_send.is_empty() {
                    tun.send_batch(&mut tun_send).await?;
                }
            }
        }
    };

    let tun_to_client = async {
        loop {
            let packet = tokio::select! {
                biased;
                control = control_receiver.recv() => {
                    let Some(control) = control else {
                        return Ok::<_, anyhow::Error>(());
                    };
                    send_data(&mut send, control, false).await?;
                    continue;
                }
                packet = return_packets.recv() => {
                    packet.ok_or_else(|| anyhow::anyhow!("HTTP/2 TUN return path closed"))?
                }
            };
            if packet.len() <= max_ip_packet
                && validate_tun_ip_packet(
                    &packet,
                    &addresses,
                    &context.shared.ip_policy,
                    &scope,
                    stream_id,
                    "http2",
                )
            {
                capsule_pool.prepare(&mut response_capsules, packet.len().saturating_add(16));
                capsule_mode.encode_packet(&packet, &mut response_capsules);
            }
            while response_capsules.len() < RESPONSE_BATCH_SIZE {
                let packet = match return_packets.try_recv() {
                    Ok(packet) => packet,
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        anyhow::bail!("HTTP/2 TUN return path closed");
                    }
                };
                if packet.len() <= max_ip_packet
                    && validate_tun_ip_packet(
                        &packet,
                        &addresses,
                        &context.shared.ip_policy,
                        &scope,
                        stream_id,
                        "http2",
                    )
                {
                    if response_capsules.is_empty() {
                        capsule_pool
                            .prepare(&mut response_capsules, packet.len().saturating_add(16));
                    }
                    capsule_mode.encode_packet(&packet, &mut response_capsules);
                }
            }
            if response_capsules.is_empty() {
                continue;
            }
            activity.touch();
            send_data(
                &mut send,
                capsule_pool.take_chunk(&mut response_capsules),
                false,
            )
            .await?;
        }
        #[allow(unreachable_code)]
        Ok::<_, anyhow::Error>(())
    };

    let relay = {
        let both = async { tokio::try_join!(client_to_tun, tun_to_client) };
        tokio::select! {
            result = both => result.map(|_| Completion::ClientClosed),
            _ = &mut idle => Ok(Completion::Idle),
        }
    };

    match relay {
        Ok(Completion::ClientClosed) => send_data(&mut send, Bytes::new(), true).await?,
        Ok(Completion::Idle) => send.send_reset(Reason::CANCEL),
        Err(error) => {
            send.send_reset(Reason::PROTOCOL_ERROR);
            return Err(error);
        }
    }
    Ok(())
}

/// Synchronous cleanup makes task cancellation safe: aborting an H2 stream
/// immediately removes its return route and releases every address lease.
struct Http2IpLease {
    shared: Arc<super::super::Shared>,
    owner: TunnelOwner,
    addresses: Vec<IpAddr>,
}

impl Drop for Http2IpLease {
    fn drop(&mut self) {
        self.shared
            .routing_table
            .remove_owned(&self.addresses, &self.owner);
        self.shared
            .address_pool
            .lock()
            .expect("address pool poisoned")
            .release_all(&self.addresses);
        info!(
            stream_id = self.owner.stream_id,
            transport = "http2",
            "CONNECT-IP tunnel closed"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::IpCapsuleMode;
    use crate::capsule::CapsuleFrame;
    use crate::capsule::decoder::CapsuleDecoder;

    #[test]
    fn standard_ip_capsule_keeps_context_id_zero() {
        let mut encoded = Vec::new();
        IpCapsuleMode::Standard.encode_packet(b"packet", &mut encoded);

        let frames = CapsuleDecoder::new().decode(&encoded).unwrap();
        assert_eq!(
            frames,
            vec![CapsuleFrame::Datagram(
                [vec![0], b"packet".to_vec()].concat()
            )]
        );
        assert_eq!(
            IpCapsuleMode::Standard.decode_packet(&[0, b'p']).unwrap(),
            Some(&b"p"[..])
        );
    }

    #[test]
    fn context_free_ip_capsule_omits_context_id_zero() {
        let mut encoded = Vec::new();
        IpCapsuleMode::ContextFree.encode_packet(b"packet", &mut encoded);

        let frames = CapsuleDecoder::new().decode(&encoded).unwrap();
        assert_eq!(frames, vec![CapsuleFrame::Datagram(b"packet".to_vec())]);
        assert_eq!(
            IpCapsuleMode::ContextFree.decode_packet(b"packet").unwrap(),
            Some(&b"packet"[..])
        );
    }

    #[test]
    fn standard_ip_capsule_ignores_unknown_context() {
        assert_eq!(
            IpCapsuleMode::Standard.decode_packet(&[1, 42]).unwrap(),
            None
        );
    }
}
