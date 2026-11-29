//! Forwards visitor connections, still TLS-encrypted, to the tunnel's node.

use std::time::Duration;

use anyhow::{Context, Result};
use tnl_core::{SidebandStream, TunnelId, protocol::FORWARD_TAG};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, copy_bidirectional_with_sizes},
    time::timeout,
};

use crate::{registry::Registry, tls::PrefixedHello};

const OPEN_STREAM_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a visitor waits for a busy tunnel to free a data transport before
/// falling back to a session stream.
const TRANSPORT_WAIT: Duration = Duration::from_millis(250);
const BUFFER_SIZE: usize = 64 * 1024;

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
        copy_bidirectional_with_sizes(visitor, &mut node, BUFFER_SIZE, BUFFER_SIZE)
            .await
            .context("tunnel forwarding failed")?;
        node.shutdown().await?;
        node.finish().await?;
        registry.recycle_transport(tunnel_id, transport);
        return Ok(());
    }

    let Some(stream) = timeout(OPEN_STREAM_TIMEOUT, registry.open(tunnel_id, FORWARD_TAG))
        .await
        .context("timed out opening a stream to the node")?
    else {
        return Ok(());
    };
    copy(visitor, &mut stream?, prefixed_hello.client_hello()).await
}

async fn copy<V, N>(visitor: &mut V, node: &mut N, client_hello: &[u8]) -> Result<()>
where
    V: AsyncRead + AsyncWrite + Unpin,
    N: AsyncRead + AsyncWrite + Unpin,
{
    node.write_all(client_hello)
        .await
        .context("could not forward the visitor's TLS ClientHello")?;
    copy_bidirectional_with_sizes(visitor, node, BUFFER_SIZE, BUFFER_SIZE)
        .await
        .context("tunnel forwarding failed")?;
    Ok(())
}
