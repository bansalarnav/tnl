//! Forwards visitor connections, still TLS-encrypted, to the tunnel's node.

use std::{
    future::{Future, poll_fn},
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::{Duration, Instant},
};

use anyhow::{Context as _, Result};
use tnl_core::{SidebandStream, TunnelId, protocol::FORWARD_TAG};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
    sync::{AcquireError, OwnedSemaphorePermit, Semaphore},
    time::timeout,
};

use crate::{
    registry::{BulkLimiters, DataTransport, Registry},
    tls::PrefixedHello,
};

const OPEN_STREAM_TIMEOUT: Duration = Duration::from_secs(10);
/// Upper bound on the 1-byte sideband reuse/retire handshake after both
/// payload directions have finished, preventing a half-closed muxado stream
/// from ever pinning a visitor or transport FD indefinitely.
const SIDEBAND_FINISH_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a visitor waits for a busy tunnel to free or open a data transport
/// before falling back to a session stream.
const TRANSPORT_WAIT: Duration = Duration::from_millis(400);
const BUFFER_SIZE: usize = 64 * 1024;
const MAX_POOLED_BUFFERS: usize = 128;

/// Bytes forwarded immediately in a single directional burst before acquiring
/// a per-tunnel bulk concurrency permit. Covers HTTP headers and small/medium
/// first TLS records so TTFB and small-request workloads never block.
const BULK_HEADSTART_BYTES: usize = 16 * 1024;
/// Fair-sharing quantum: a continuous stream yields its bulk permit after
/// forwarding this many bytes so infinite streams cannot starve other visitors.
const BULK_QUANTUM_BYTES: usize = 1024 * 1024;
/// Maximum wall-clock time a single bulk permit is held before yielding,
/// preventing stalled/slow visitors from pinning a permit indefinitely.
const BULK_MAX_HOLD: Duration = Duration::from_millis(250);

static BUFFER_POOL: Mutex<Vec<Box<[u8]>>> = Mutex::new(Vec::new());

struct PooledBuffer(Option<Box<[u8]>>);

impl PooledBuffer {
    fn acquire() -> Self {
        let buffer = BUFFER_POOL
            .lock()
            .expect("relay buffer pool lock poisoned")
            .pop()
            .unwrap_or_else(|| vec![0_u8; BUFFER_SIZE].into_boxed_slice());
        Self(Some(buffer))
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        self.0.as_deref().expect("pooled buffer still present")
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [u8] {
        self.0.as_deref_mut().expect("pooled buffer still present")
    }
}

impl Drop for PooledBuffer {
    fn drop(&mut self) {
        if let Some(buffer) = self.0.take() {
            let mut pool = BUFFER_POOL.lock().expect("relay buffer pool lock poisoned");
            if pool.len() < MAX_POOLED_BUFFERS {
                pool.push(buffer);
            }
        }
    }
}

/// Forwards `visitor` to the node serving `tunnel_id`. `prefixed_hello` holds
/// the activation marker immediately followed by the visitor's TLS ClientHello.
pub(crate) async fn forward<S>(
    registry: &Registry,
    tunnel_id: &TunnelId,
    prefixed_hello: &PrefixedHello,
    visitor: &mut S,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let bulk_limiters = registry.bulk_limiters(tunnel_id);
    let transport = if registry.prefers_transports(tunnel_id) {
        registry
            .take_transport_within(tunnel_id, TRANSPORT_WAIT)
            .await
    } else {
        None
    };

    if let Some(mut transport) = transport {
        // Send [ACTIVATION_MARKER | ClientHello] in a single write syscall / TCP segment.
        transport
            .data
            .write_all(prefixed_hello.activation_and_hello())
            .await
            .context("could not activate the data transport")?;
        let mut node = SidebandStream::with_initial_written(
            &mut transport.data,
            &mut transport.sideband,
            prefixed_hello.client_hello().len() as u64,
        );
        copy_bidirectional_pooled(visitor, &mut node, bulk_limiters.as_ref())
            .await
            .context("tunnel forwarding failed")?;
        node.shutdown().await?;
        // Exchange reuse/retire handshake cleanly on the sideband stream so
        // neither peer drops the muxado stream while an ACK byte is in flight.
        let keep = !DataTransport::is_io_congestion_scarred(&***node.inner());
        let reuse = matches!(
            timeout(SIDEBAND_FINISH_TIMEOUT, node.finish_or_retire(keep)).await,
            Ok(Ok(true))
        );
        if reuse {
            registry.recycle_transport(tunnel_id, transport);
        }
        return Ok(());
    }

    let Some(stream) = timeout(OPEN_STREAM_TIMEOUT, registry.open(tunnel_id, FORWARD_TAG))
        .await
        .context("timed out opening a stream to the node")?
    else {
        return Ok(());
    };
    let mut stream = stream?;
    stream
        .write_all(prefixed_hello.client_hello())
        .await
        .context("could not forward the visitor's TLS ClientHello")?;
    copy_bidirectional_pooled(visitor, &mut stream, bulk_limiters.as_ref())
        .await
        .context("tunnel forwarding failed")
}

enum HalfState {
    Transferring,
    ShuttingDown,
    Done,
}

type AcquireFuture = Pin<Box<dyn Future<Output = Result<OwnedSemaphorePermit, AcquireError>> + Send>>;

struct BulkGate {
    semaphore: Arc<Semaphore>,
    permit: Option<(OwnedSemaphorePermit, Instant)>,
    acquiring: Option<AcquireFuture>,
    burst_bytes: usize,
    quantum_bytes: usize,
}

impl BulkGate {
    fn new(semaphore: Arc<Semaphore>) -> Self {
        Self {
            semaphore,
            permit: None,
            acquiring: None,
            burst_bytes: 0,
            quantum_bytes: 0,
        }
    }

    /// Resets burst tracking when traffic flows in the opposite direction while
    /// this direction is idle (e.g. a new HTTP request on a keepalive
    /// connection). Active bulk transfers keep their permit/queue position so
    /// small reverse control traffic (like HTTP/2 WINDOW_UPDATE) does not cause
    /// permit churn or bypass the concurrency cap.
    #[inline]
    fn reset_turn(&mut self) {
        if self.permit.is_none() && self.acquiring.is_none() {
            self.burst_bytes = 0;
        }
    }

    #[inline]
    fn release(&mut self) {
        self.permit = None;
        self.acquiring = None;
        self.quantum_bytes = 0;
    }

    #[inline]
    fn record_bytes(&mut self, n: usize) {
        self.burst_bytes = self.burst_bytes.saturating_add(n);
        if self.permit.is_some() {
            self.quantum_bytes = self.quantum_bytes.saturating_add(n);
        }
    }

    /// Ensures this direction holds a bulk permit once `burst_bytes` exceeds
    /// [`BULK_HEADSTART_BYTES`]. Yields fairly after [`BULK_QUANTUM_BYTES`] or
    /// [`BULK_MAX_HOLD`] if other bulk streams are waiting.
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if self.burst_bytes < BULK_HEADSTART_BYTES {
            return Poll::Ready(());
        }
        if let Some((_, acquired_at)) = &self.permit {
            if self.quantum_bytes >= BULK_QUANTUM_BYTES || acquired_at.elapsed() >= BULK_MAX_HOLD {
                // Only yield if another waiter is actually queued; if permits
                // are available we keep going without extra wakeups.
                self.permit = None;
                self.quantum_bytes = 0;
            } else {
                return Poll::Ready(());
            }
        }
        if self.acquiring.is_none() {
            if let Ok(permit) = Arc::clone(&self.semaphore).try_acquire_owned() {
                self.permit = Some((permit, Instant::now()));
                self.quantum_bytes = 0;
                return Poll::Ready(());
            }
            let sem = Arc::clone(&self.semaphore);
            self.acquiring = Some(Box::pin(async move { sem.acquire_owned().await }));
        }
        if let Some(fut) = self.acquiring.as_mut() {
            match fut.as_mut().poll(cx) {
                Poll::Ready(Ok(permit)) => {
                    self.acquiring = None;
                    self.permit = Some((permit, Instant::now()));
                    self.quantum_bytes = 0;
                    Poll::Ready(())
                }
                Poll::Ready(Err(_)) => {
                    self.acquiring = None;
                    Poll::Ready(())
                }
                Poll::Pending => Poll::Pending,
            }
        } else {
            Poll::Ready(())
        }
    }
}

struct Half {
    buf: PooledBuffer,
    pos: usize,
    cap: usize,
    read_done: bool,
    state: HalfState,
    gate: Option<BulkGate>,
}

impl Half {
    fn new(semaphore: Option<Arc<Semaphore>>) -> Self {
        Self {
            buf: PooledBuffer::acquire(),
            pos: 0,
            cap: 0,
            read_done: false,
            state: HalfState::Transferring,
            gate: semaphore.map(BulkGate::new),
        }
    }

    #[inline]
    fn reset_turn(&mut self) {
        if let Some(gate) = self.gate.as_mut() {
            gate.reset_turn();
        }
    }

    fn poll_transfer<R, W>(
        &mut self,
        cx: &mut Context<'_>,
        reader: &mut R,
        writer: &mut W,
    ) -> Poll<io::Result<bool>>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let mut transferred_any = false;
        loop {
            match self.state {
                HalfState::Transferring => {
                    if self.pos == self.cap && !self.read_done {
                        if let Some(gate) = self.gate.as_mut()
                            && gate.poll_ready(cx).is_pending()
                        {
                            return if transferred_any {
                                Poll::Ready(Ok(true))
                            } else {
                                Poll::Pending
                            };
                        }
                        let mut rb = ReadBuf::new(self.buf.as_mut_slice());
                        match Pin::new(&mut *reader).poll_read(cx, &mut rb) {
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    self.read_done = true;
                                } else {
                                    self.pos = 0;
                                    self.cap = n;
                                    transferred_any = true;
                                    if let Some(gate) = self.gate.as_mut() {
                                        gate.record_bytes(n);
                                    }
                                }
                            }
                            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                            Poll::Pending => {
                                // Caught up with the reader (e.g. response finished
                                // or waiting on network RTT): release any held bulk
                                // permit immediately so idle flows never stall active ones.
                                if let Some(gate) = self.gate.as_mut() {
                                    gate.release();
                                }
                                return if transferred_any {
                                    Poll::Ready(Ok(true))
                                } else {
                                    Poll::Pending
                                };
                            }
                        }
                    }

                    while self.pos < self.cap {
                        match Pin::new(&mut *writer)
                            .poll_write(cx, &self.buf.as_slice()[self.pos..self.cap])
                        {
                            Poll::Ready(Ok(0)) => {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::WriteZero,
                                    "write zero byte into writer",
                                )));
                            }
                            Poll::Ready(Ok(n)) => {
                                self.pos += n;
                                transferred_any = true;
                            }
                            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                            Poll::Pending => {
                                return if transferred_any {
                                    Poll::Ready(Ok(true))
                                } else {
                                    Poll::Pending
                                };
                            }
                        }
                    }

                    if self.pos == self.cap {
                        self.pos = 0;
                        self.cap = 0;
                        if self.read_done {
                            if let Some(gate) = self.gate.as_mut() {
                                gate.release();
                            }
                            self.state = HalfState::ShuttingDown;
                        }
                    }
                }
                HalfState::ShuttingDown => match Pin::new(&mut *writer).poll_shutdown(cx) {
                    Poll::Ready(Ok(())) => {
                        self.state = HalfState::Done;
                        return Poll::Ready(Ok(false));
                    }
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => return Poll::Pending,
                },
                HalfState::Done => return Poll::Ready(Ok(false)),
            }
        }
    }

    #[inline]
    fn is_done(&self) -> bool {
        matches!(self.state, HalfState::Done)
    }
}

async fn copy_bidirectional_pooled<A, B>(
    a: &mut A,
    b: &mut B,
    limiters: Option<&BulkLimiters>,
) -> io::Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let mut a_to_b = Half::new(limiters.map(|l| Arc::clone(&l.visitor_to_node)));
    let mut b_to_a = Half::new(limiters.map(|l| Arc::clone(&l.node_to_visitor)));

    poll_fn(|cx| {
        loop {
            let mut progressed = false;
            if let Poll::Ready(res) = a_to_b.poll_transfer(cx, a, b) {
                let moved = res?;
                if moved {
                    b_to_a.reset_turn();
                    progressed = true;
                }
            }
            if let Poll::Ready(res) = b_to_a.poll_transfer(cx, b, a) {
                let moved = res?;
                if moved {
                    a_to_b.reset_turn();
                    progressed = true;
                }
            }
            if a_to_b.is_done() && b_to_a.is_done() {
                return Poll::Ready(Ok(()));
            }
            if !progressed {
                return Poll::Pending;
            }
        }
    })
    .await
}

#[cfg(test)]
mod tests {
    use std::{
        sync::Arc,
        task::{Context, Waker},
    };

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt, duplex},
        sync::Semaphore,
    };

    use super::{BULK_HEADSTART_BYTES, BulkGate, copy_bidirectional_pooled};
    use crate::registry::BulkLimiters;

    #[tokio::test]
    async fn small_bursts_bypass_bulk_semaphore() {
        let sem = Arc::new(Semaphore::new(1));
        let _held = Arc::clone(&sem).acquire_owned().await.unwrap();

        let mut gate = BulkGate::new(sem);
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);

        // Below BULK_HEADSTART_BYTES, poll_ready succeeds even when 0 permits remain.
        assert!(gate.poll_ready(&mut cx).is_ready());
        gate.record_bytes(BULK_HEADSTART_BYTES - 1);
        assert!(gate.poll_ready(&mut cx).is_ready());

        // Reaching the headstart threshold requires a permit and blocks when exhausted.
        gate.record_bytes(1);
        assert!(gate.poll_ready(&mut cx).is_pending());

        // Reverse traffic while actively waiting does not reset the burst or drop the queue slot.
        gate.reset_turn();
        assert!(gate.poll_ready(&mut cx).is_pending());

        // After releasing and receiving reverse traffic, the next turn gets a fresh headstart.
        gate.release();
        gate.reset_turn();
        assert!(gate.poll_ready(&mut cx).is_ready());
    }

    #[tokio::test]
    async fn bulk_gate_caps_concurrent_transfers_and_completes_all() {
        let limiters = BulkLimiters {
            visitor_to_node: Arc::new(Semaphore::new(2)),
            node_to_visitor: Arc::new(Semaphore::new(2)),
        };

        let payload_len = 256 * 1024;
        let mut handles = Vec::new();
        for i in 0..6_u8 {
            let limiters = limiters.clone();
            handles.push(tokio::spawn(async move {
                let (mut visitor_client, mut visitor_relay) = duplex(16 * 1024);
                let (mut node_relay, mut node_server) = duplex(16 * 1024);

                let forward = tokio::spawn(async move {
                    copy_bidirectional_pooled(&mut visitor_relay, &mut node_relay, Some(&limiters))
                        .await
                        .unwrap();
                });

                let expected = vec![i; payload_len];
                let send = tokio::spawn(async move {
                    node_server.write_all(&expected).await.unwrap();
                    node_server.shutdown().await.unwrap();
                });

                let mut received = Vec::with_capacity(payload_len);
                visitor_client.read_to_end(&mut received).await.unwrap();
                visitor_client.shutdown().await.unwrap();

                send.await.unwrap();
                forward.await.unwrap();

                assert_eq!(received.len(), payload_len);
                assert!(received.iter().all(|&b| b == i));
            }));
        }

        for handle in handles {
            handle.await.unwrap();
        }
        assert_eq!(limiters.node_to_visitor.available_permits(), 2);
        assert_eq!(limiters.visitor_to_node.available_permits(), 2);
    }
}
