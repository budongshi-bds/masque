//! Shared HTTP/2 stream lifecycle helpers.

use std::future::{Future, poll_fn};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::{Buf as _, Bytes, BytesMut};
use h2::server::SendResponse;
use h2::{Reason, SendStream};
use http::{Response, StatusCode};
use tokio::sync::mpsc;

use crate::metrics::{ShardMetrics, TunnelProtocol};

/// Stop waiting for pre-response work when the peer resets the stream.
pub(super) async fn until_reset<T>(
    respond: &mut SendResponse<Bytes>,
    work: impl Future<Output = T>,
) -> Option<T> {
    tokio::select! {
        biased;
        _ = poll_fn(|cx| respond.poll_reset(cx)) => None,
        result = work => Some(result),
    }
}

pub(super) async fn send_data(
    send: &mut SendStream<Bytes>,
    mut data: Bytes,
    end_stream: bool,
) -> Result<(), h2::Error> {
    if data.is_empty() {
        return send.send_data(data, end_stream);
    }

    while data.has_remaining() {
        send.reserve_capacity(data.remaining());
        let capacity = poll_fn(|cx| send.poll_capacity(cx))
            .await
            .ok_or_else(|| h2::Error::from(Reason::STREAM_CLOSED))??;
        let take = capacity.min(data.remaining());
        let chunk = if take == data.len() {
            std::mem::take(&mut data)
        } else {
            data.split_to(take)
        };
        let finished = end_stream && data.is_empty();
        send.send_data(chunk, finished)?;
    }
    Ok(())
}

pub(super) fn send_error(
    respond: &mut SendResponse<Bytes>,
    status: StatusCode,
) -> Result<(), h2::Error> {
    send_error_with_proxy_status(respond, status, None)
}

pub(super) fn send_error_with_proxy_status(
    respond: &mut SendResponse<Bytes>,
    status: StatusCode,
    proxy_status: Option<&'static str>,
) -> Result<(), h2::Error> {
    let mut response = Response::builder().status(status);
    if let Some(value) = proxy_status {
        response = response.header("proxy-status", value);
    }
    let response = response.body(()).expect("static error response is valid");
    respond.send_response(response, true).map(|_| ())
}

pub(super) struct Activity {
    started: Instant,
    last_millis: std::sync::atomic::AtomicU64,
}

impl Activity {
    pub(super) fn new() -> Self {
        Self {
            started: Instant::now(),
            last_millis: std::sync::atomic::AtomicU64::new(0),
        }
    }

    pub(super) fn touch(&self) {
        use std::sync::atomic::Ordering;
        let elapsed = self.started.elapsed().as_millis().min(u64::MAX as u128) as u64;
        self.last_millis.store(elapsed, Ordering::Relaxed);
    }

    fn idle_for(&self) -> Duration {
        use std::sync::atomic::Ordering;
        let last = self.last_millis.load(Ordering::Relaxed);
        let now = self.started.elapsed().as_millis().min(u64::MAX as u128) as u64;
        Duration::from_millis(now.saturating_sub(last))
    }
}

pub(super) async fn wait_until_idle(activity: Arc<Activity>, timeout: Duration) {
    loop {
        let remaining = timeout.saturating_sub(activity.idle_for());
        if remaining.is_zero() {
            return;
        }
        tokio::time::sleep(remaining).await;
    }
}

pub(super) struct ConnectionMetricsGuard {
    metrics: Arc<ShardMetrics>,
}

impl ConnectionMetricsGuard {
    pub(super) fn new(metrics: Arc<ShardMetrics>) -> Self {
        metrics.connection_opened();
        Self { metrics }
    }
}

impl Drop for ConnectionMetricsGuard {
    fn drop(&mut self) {
        self.metrics.connection_closed();
    }
}

pub(super) struct TunnelMetricsGuard {
    metrics: Arc<ShardMetrics>,
    protocol: TunnelProtocol,
}

impl TunnelMetricsGuard {
    pub(super) fn new(metrics: Arc<ShardMetrics>, protocol: TunnelProtocol) -> Self {
        metrics.tunnel_opened(protocol);
        Self { metrics, protocol }
    }
}

impl Drop for TunnelMetricsGuard {
    fn drop(&mut self) {
        self.metrics.tunnel_closed(self.protocol);
    }
}

const H2_CAPSULE_SLAB_POOL_SLOTS: usize = 4;
const SMALL_COPY_SLAB_MIN: usize = 16 * 1024;

struct CapsuleReturnPool {
    returned: mpsc::Sender<BytesMut>,
}

struct PooledCapsuleSlab {
    buffer: BytesMut,
    pool: Arc<CapsuleReturnPool>,
}

impl AsRef<[u8]> for PooledCapsuleSlab {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.buffer
    }
}

impl Drop for PooledCapsuleSlab {
    fn drop(&mut self) {
        let mut buffer = std::mem::take(&mut self.buffer);
        buffer.clear();
        let _ = self.pool.returned.try_send(buffer);
    }
}

/// Bounded 4-slot slab pool for HTTP/2 response capsule encoding.
///
/// Transfers finished slabs directly to `h2::SendStream` via `Bytes::from_owner`
/// and returns them when dropped, copying out tiny chunks so they cannot pin
/// a large slab.
pub(super) struct CapsuleSlabPool {
    available: mpsc::Receiver<BytesMut>,
    pool: Arc<CapsuleReturnPool>,
}

impl CapsuleSlabPool {
    pub(super) fn new() -> Self {
        let (returned, available) = mpsc::channel(H2_CAPSULE_SLAB_POOL_SLOTS);
        Self {
            available,
            pool: Arc::new(CapsuleReturnPool { returned }),
        }
    }

    pub(super) fn prepare(&mut self, buf: &mut BytesMut, min_capacity: usize) {
        if buf.capacity() >= min_capacity {
            return;
        }
        *buf = if let Ok(mut recycled) = self.available.try_recv() {
            recycled.clear();
            if recycled.capacity() < min_capacity {
                recycled.reserve(min_capacity);
            }
            recycled
        } else {
            BytesMut::with_capacity(min_capacity)
        };
    }

    pub(super) fn take_chunk(&self, buf: &mut BytesMut) -> Bytes {
        if buf.capacity() >= SMALL_COPY_SLAB_MIN && buf.len() < buf.capacity() / 4 {
            let data = Bytes::copy_from_slice(buf);
            buf.clear();
            return data;
        }
        let buffer = std::mem::take(buf);
        Bytes::from_owner(PooledCapsuleSlab {
            buffer,
            pool: Arc::clone(&self.pool),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capsule_slab_pool_recycles_slabs_and_copies_tiny_chunks() {
        let mut pool = CapsuleSlabPool::new();
        let mut buf = BytesMut::new();

        pool.prepare(&mut buf, 32 * 1024);
        let slab_ptr = buf.as_ptr();
        let slab_cap = buf.capacity();
        assert!(slab_cap >= 32 * 1024);

        // A small write relative to slab capacity is copied out so the slab
        // stays immediately available without waiting on h2 drop.
        buf.extend_from_slice(&[0xab; 128]);
        let small = pool.take_chunk(&mut buf);
        assert_eq!(&small[..], &[0xab; 128]);
        assert!(buf.is_empty());
        assert_eq!(buf.capacity(), slab_cap);
        assert_eq!(buf.as_ptr(), slab_ptr);

        // A substantial write hands ownership to h2 and returns the slab on Drop.
        buf.extend_from_slice(&[0xcd; 16 * 1024]);
        let large = pool.take_chunk(&mut buf);
        assert_eq!(buf.capacity(), 0);
        assert_eq!(large.len(), 16 * 1024);
        assert_eq!(large.as_ptr(), slab_ptr);

        drop(large);
        pool.prepare(&mut buf, 16 * 1024);
        assert_eq!(buf.as_ptr(), slab_ptr);
        assert!(buf.capacity() >= slab_cap);
    }
}
