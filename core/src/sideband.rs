use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

const SIDEBAND_COUNT_LENGTH: usize = size_of::<u64>();
const SIDEBAND_ACK: u8 = 0xa5;
/// Sent instead of [`SIDEBAND_ACK`] when a peer wants to retire a transport
/// cleanly after the current visitor finishes (e.g. congestion scarring).
/// Older peers reject any byte other than `SIDEBAND_ACK` and drop the
/// transport immediately without leaving a half-closed muxado stream behind.
const SIDEBAND_RETIRE: u8 = 0x5a;

/// One visitor byte stream over a reusable data transport, with its end
/// signalled over a separate sideband stream.
///
/// Payload reads and writes go directly to `inner`, unframed. On shutdown, each
/// peer sends its payload byte count over `sideband`. The receiver returns EOF
/// only after consuming exactly that many bytes. After both directions finish,
/// [`finish`](Self::finish) exchanges acknowledgements so neither peer reuses
/// `inner` before the other has consumed everything.
pub struct SidebandStream<S, C> {
    inner: S,
    sideband: C,
    bytes_read: u64,
    read_count: [u8; SIDEBAND_COUNT_LENGTH],
    read_count_offset: usize,
    read_limit: Option<u64>,
    read_finished: bool,
    bytes_written: u64,
    write_count: [u8; SIDEBAND_COUNT_LENGTH],
    write_count_offset: usize,
    write_count_started: bool,
    write_finished: bool,
}

impl<S, C> SidebandStream<S, C> {
    pub fn new(inner: S, sideband: C) -> Self {
        Self::with_initial_written(inner, sideband, 0)
    }

    /// Creates a stream accounting for `initial_written` payload bytes that
    /// were already written to `inner` (for example, coalesced with the
    /// activation marker in a single write syscall).
    pub fn with_initial_written(inner: S, sideband: C, initial_written: u64) -> Self {
        Self {
            inner,
            sideband,
            bytes_read: 0,
            read_count: [0; SIDEBAND_COUNT_LENGTH],
            read_count_offset: 0,
            read_limit: None,
            read_finished: false,
            bytes_written: initial_written,
            write_count: [0; SIDEBAND_COUNT_LENGTH],
            write_count_offset: 0,
            write_count_started: false,
            write_finished: false,
        }
    }

    /// Returns a shared reference to the underlying data stream.
    pub fn inner(&self) -> &S {
        &self.inner
    }

    /// Returns whether the incoming direction has reached its sideband boundary.
    pub fn is_read_finished(&self) -> bool {
        self.read_finished
    }

    /// Returns whether both directions have reached their boundary.
    pub fn is_finished(&self) -> bool {
        self.read_finished && self.write_finished
    }

    /// Completes the boundary handshake after both payload directions finish.
    pub async fn finish(&mut self) -> io::Result<()>
    where
        C: AsyncRead + AsyncWrite + Unpin,
    {
        if self.finish_or_retire(true).await? {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "peer retired data transport",
            ))
        }
    }

    /// Completes the boundary handshake, signalling whether this peer wishes to
    /// keep (`reuse = true`) or retire (`reuse = false`) the transport.
    ///
    /// Returns `Ok(true)` only when both peers agree to reuse the transport,
    /// and `Ok(false)` when either peer requested retirement. Exchanging a byte
    /// in both directions ensures neither peer drops the multiplexed sideband
    /// stream while an acknowledgement byte is still in flight.
    pub async fn finish_or_retire(&mut self, reuse: bool) -> io::Result<bool>
    where
        C: AsyncRead + AsyncWrite + Unpin,
    {
        if !self.is_finished() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "sideband transport payload did not finish in both directions",
            ));
        }
        // The payload and byte count use different TCP connections. Do not let
        // either peer reuse the payload connection until both boundaries have
        // arrived and been consumed.
        let byte = if reuse { SIDEBAND_ACK } else { SIDEBAND_RETIRE };
        self.sideband.write_all(&[byte]).await?;
        self.sideband.flush().await?;
        match self.sideband.read_u8().await? {
            SIDEBAND_ACK => Ok(reuse),
            SIDEBAND_RETIRE => Ok(false),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid sideband transport acknowledgement",
            )),
        }
    }

    fn poll_sideband_limit(&mut self, context: &mut Context<'_>) -> Poll<io::Result<u64>>
    where
        C: AsyncRead + Unpin,
    {
        while self.read_count_offset < SIDEBAND_COUNT_LENGTH {
            let mut count = ReadBuf::new(
                &mut self.read_count[self.read_count_offset..SIDEBAND_COUNT_LENGTH],
            );
            match Pin::new(&mut self.sideband).poll_read(context, &mut count) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {
                    let read = count.filled().len();
                    if read == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "sideband closed before the payload byte count",
                        )));
                    }
                    self.read_count_offset += read;
                }
            }
        }
        let limit = u64::from_be_bytes(self.read_count);
        if limit < self.bytes_read {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "sideband payload byte count is smaller than data already received",
            )));
        }
        self.read_limit = Some(limit);
        Poll::Ready(Ok(limit))
    }
}

impl<S, C> AsyncRead for SidebandStream<S, C>
where
    S: AsyncRead + Unpin,
    C: AsyncRead + Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buffer.remaining() == 0 || this.read_finished {
            return Poll::Ready(Ok(()));
        }

        // Fast path: when no boundary has been received yet, poll the raw data
        // socket first. Because the peer cannot reuse the data socket for a
        // later visitor until `finish()` exchanges ACKs, every byte currently
        // readable from `inner` is guaranteed to belong to this visitor. This
        // avoids polling the muxado sideband stream on every hot-path read.
        if this.read_limit.is_none() {
            let before = buffer.filled().len();
            match Pin::new(&mut this.inner).poll_read(context, buffer) {
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {
                    let read = buffer.filled().len() - before;
                    if read == 0 {
                        // Peer may have closed `inner` immediately after sending
                        // the sideband boundary (e.g. shutting down or shrinking
                        // the pool). Check `sideband` before reporting an error.
                        return match this.poll_sideband_limit(context) {
                            Poll::Ready(Ok(limit)) if limit == this.bytes_read => {
                                this.read_finished = true;
                                Poll::Ready(Ok(()))
                            }
                            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                            Poll::Pending => Poll::Pending,
                            Poll::Ready(Ok(_)) => Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "raw data transport closed before its sideband boundary",
                            ))),
                        };
                    }
                    this.bytes_read =
                        this.bytes_read.checked_add(read as u64).ok_or_else(|| {
                            io::Error::new(io::ErrorKind::InvalidData, "payload byte count overflow")
                        })?;
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => match this.poll_sideband_limit(context) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(limit)) => {
                        if limit == this.bytes_read {
                            this.read_finished = true;
                            return Poll::Ready(Ok(()));
                        }
                        // Fall through to re-poll `inner` once with the now-known
                        // limit in case final bytes arrived right after `Pending`.
                    }
                },
            }
        }

        let limit = this.read_limit.expect("read_limit is set");
        if limit == this.bytes_read {
            this.read_finished = true;
            return Poll::Ready(Ok(()));
        }

        let capacity = buffer
            .remaining()
            .min(usize::try_from(limit - this.bytes_read).unwrap_or(usize::MAX));
        let destination = &mut buffer.initialize_unfilled()[..capacity];
        let mut limited = ReadBuf::new(destination);
        match Pin::new(&mut this.inner).poll_read(context, &mut limited) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Ready(Ok(())) => {
                let read = limited.filled().len();
                if read == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "raw data transport closed before its sideband boundary",
                    )));
                }
                this.bytes_read = this.bytes_read.checked_add(read as u64).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "payload byte count overflow")
                })?;
                buffer.advance(read);
                if this.bytes_read == limit {
                    this.read_finished = true;
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl<S, C> AsyncWrite for SidebandStream<S, C>
where
    S: AsyncWrite + Unpin,
    C: AsyncWrite + Unpin,
{
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.write_count_started {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "sideband transport stream is finished",
            )));
        }
        match Pin::new(&mut this.inner).poll_write(context, buffer) {
            Poll::Ready(Ok(written)) => {
                this.bytes_written =
                    this.bytes_written
                        .checked_add(written as u64)
                        .ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                "payload byte count overflow",
                            )
                        })?;
                Poll::Ready(Ok(written))
            }
            result => result,
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffers: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.write_count_started {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "sideband transport stream is finished",
            )));
        }
        match Pin::new(&mut this.inner).poll_write_vectored(context, buffers) {
            Poll::Ready(Ok(written)) => {
                this.bytes_written =
                    this.bytes_written
                        .checked_add(written as u64)
                        .ok_or_else(|| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                "payload byte count overflow",
                            )
                        })?;
                Poll::Ready(Ok(written))
            }
            result => result,
        }
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(context)
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.write_finished {
            return Poll::Ready(Ok(()));
        }
        if !this.write_count_started {
            this.write_count = this.bytes_written.to_be_bytes();
            this.write_count_started = true;
        }
        while this.write_count_offset < SIDEBAND_COUNT_LENGTH {
            match Pin::new(&mut this.sideband)
                .poll_write(context, &this.write_count[this.write_count_offset..])
            {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "could not write sideband payload byte count",
                    )));
                }
                Poll::Ready(Ok(written)) => this.write_count_offset += written,
            }
        }
        match Pin::new(&mut this.sideband).poll_flush(context) {
            Poll::Ready(Ok(())) => {
                this.write_finished = true;
                Poll::Ready(Ok(()))
            }
            result => result,
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::SidebandStream;

    #[tokio::test]
    async fn carries_sequential_raw_streams_with_sideband_boundaries() {
        let (mut left_data, mut right_data) = tokio::io::duplex(1024);
        let (mut left_control, mut right_control) = tokio::io::duplex(128);
        let left_task = tokio::spawn(async move {
            for (sent, expected) in [
                (b"left one".as_slice(), b"right one".as_slice()),
                (b"left two".as_slice(), b"right two".as_slice()),
            ] {
                let mut stream = SidebandStream::new(&mut left_data, &mut left_control);
                stream.write_all(sent).await.unwrap();
                stream.shutdown().await.unwrap();
                let mut received = Vec::new();
                stream.read_to_end(&mut received).await.unwrap();
                assert_eq!(received, expected);
                stream.finish().await.unwrap();
            }
        });
        let right_task = tokio::spawn(async move {
            for (sent, expected) in [
                (b"right one".as_slice(), b"left one".as_slice()),
                (b"right two".as_slice(), b"left two".as_slice()),
            ] {
                let mut stream = SidebandStream::new(&mut right_data, &mut right_control);
                stream.write_all(sent).await.unwrap();
                stream.shutdown().await.unwrap();
                let mut received = Vec::new();
                stream.read_to_end(&mut received).await.unwrap();
                assert_eq!(received, expected);
                stream.finish().await.unwrap();
            }
        });

        left_task.await.unwrap();
        right_task.await.unwrap();
    }

    #[tokio::test]
    async fn accounts_for_initial_written_bytes_and_handles_delayed_boundary() {
        let (mut left_data, mut right_data) = tokio::io::duplex(4096);
        let (mut left_control, mut right_control) = tokio::io::duplex(128);

        let left_task = tokio::spawn(async move {
            let prefix = b"client-hello";
            left_data.write_all(prefix).await.unwrap();
            let mut stream = SidebandStream::with_initial_written(
                &mut left_data,
                &mut left_control,
                prefix.len() as u64,
            );
            stream.write_all(b"-and-payload").await.unwrap();
            stream.shutdown().await.unwrap();
            let mut buf = Vec::new();
            stream.read_to_end(&mut buf).await.unwrap();
            assert_eq!(buf, b"reply");
            assert!(stream.is_read_finished());
            stream.finish().await.unwrap();
        });

        let right_task = tokio::spawn(async move {
            let mut stream = SidebandStream::new(&mut right_data, &mut right_control);
            let mut buf = Vec::new();
            stream.read_to_end(&mut buf).await.unwrap();
            assert_eq!(buf, b"client-hello-and-payload");
            stream.write_all(b"reply").await.unwrap();
            stream.shutdown().await.unwrap();
            stream.finish().await.unwrap();
        });

        left_task.await.unwrap();
        right_task.await.unwrap();
    }

    #[tokio::test]
    async fn handles_peer_closing_data_immediately_after_sideband_boundary() {
        let (mut left_data, mut right_data) = tokio::io::duplex(4096);
        let (mut left_sb, mut right_sb) = tokio::io::duplex(128);

        let sender = tokio::spawn(async move {
            {
                let mut stream = SidebandStream::new(&mut right_data, &mut right_sb);
                stream.write_all(b"final-response").await.unwrap();
                stream.shutdown().await.unwrap();
            }
            // Drop `right_data` right after sending the sideband count while
            // keeping `right_sb` open long enough for the receiver to read EOF.
            drop(right_data);
            tokio::task::yield_now().await;
            drop(right_sb);
        });

        let mut reader = SidebandStream::new(&mut left_data, &mut left_sb);
        let mut got = Vec::new();
        reader.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"final-response");
        assert!(reader.is_read_finished());
        sender.await.unwrap();
    }

    #[tokio::test]
    async fn finish_or_retire_exchanges_cleanly_over_muxado_session() {
        use std::time::Duration;
        use tokio::time::timeout;

        use crate::{Session, SessionConfig};

        let (left_ctrl, right_ctrl) = tokio::io::duplex(256 * 1024);
        let config = SessionConfig::default().without_heartbeat();
        let (client, server) = tokio::join!(
            Session::client(left_ctrl, config),
            Session::server(right_ctrl, config)
        );
        let (mut client, server) = (client.unwrap(), server.unwrap());

        for _ in 0..32 {
            let (mut left_data, mut right_data) = tokio::io::duplex(4096);
            let (mut left_sb, mut right_sb) = tokio::join!(
                async { server.open("sb").await.unwrap() },
                async { client.accept().await.unwrap() }
            );

            let relay_side = tokio::spawn(async move {
                let mut stream = SidebandStream::new(&mut left_data, &mut left_sb);
                stream.write_all(b"req").await.unwrap();
                stream.shutdown().await.unwrap();
                let mut got = Vec::new();
                stream.read_to_end(&mut got).await.unwrap();
                assert_eq!(got, b"resp");
                let reuse = timeout(Duration::from_secs(2), stream.finish_or_retire(true))
                    .await
                    .expect("relay finish_or_retire must not hang")
                    .unwrap();
                assert!(!reuse);
            });

            let node_side = tokio::spawn(async move {
                let mut stream = SidebandStream::new(&mut right_data, &mut right_sb);
                let mut got = Vec::new();
                stream.read_to_end(&mut got).await.unwrap();
                assert_eq!(got, b"req");
                stream.write_all(b"resp").await.unwrap();
                stream.shutdown().await.unwrap();
                let reuse = timeout(Duration::from_secs(2), stream.finish_or_retire(false))
                    .await
                    .expect("node finish_or_retire must not hang")
                    .unwrap();
                assert!(!reuse);
            });

            relay_side.await.unwrap();
            node_side.await.unwrap();
        }
    }
}
