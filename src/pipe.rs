// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Proxy
// SPDX-License-Identifier: Apache-2.0

//! Bidirectional TCP pipe - copies bytes between client and backend
//! in both directions until either side closes.

use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

/// Pipe bytes bidirectionally between `client` and `backend`.
///
/// Uses `tokio::io::copy` in both directions via `tokio::join!`. When
/// either direction completes (EOF or error), both halves are shut down.
/// No timeout - long-lived connections (SSE, WebSocket) are supported.
pub async fn pipe_bidirectional(mut client: TcpStream, mut backend: TcpStream) {
    let (mut client_rd, mut client_wr) = client.split();
    let (mut backend_rd, mut backend_wr) = backend.split();

    let c2b = tokio::io::copy(&mut client_rd, &mut backend_wr);
    let b2c = tokio::io::copy(&mut backend_rd, &mut client_wr);

    tokio::select! {
        _ = c2b => {
            let _ = client_wr.shutdown().await;
            let _ = backend_wr.shutdown().await;
        }
        _ = b2c => {
            let _ = client_wr.shutdown().await;
            let _ = backend_wr.shutdown().await;
        }
    }
}

/// Pipe bytes bidirectionally after prepending a PROXY protocol v2 header
/// announcing `client_addr` (design §3.7 rule 1).
///
/// The backend's TLS acceptor parses the header only when this proxy's
/// address is a registered proxy instance, so the service behind the L4
/// passthrough learns the real client address instead of the proxy's.
pub async fn pipe_bidirectional_with_proxy_v2(
    client: TcpStream,
    mut backend: TcpStream,
    client_addr: std::net::SocketAddr,
    backend_addr: std::net::SocketAddr,
) {
    use tokio::io::AsyncWriteExt as _;
    if let Some(header) = sentin8_proxy_v2_header(client_addr, backend_addr) {
        if backend.write_all(&header).await.is_err() {
            return;
        }
    }
    pipe_bidirectional(client, backend).await;
}

/// Build a PROXY protocol v2 header (IPv4 or IPv6 source/destination).
fn sentin8_proxy_v2_header(
    client: std::net::SocketAddr,
    destination: std::net::SocketAddr,
) -> Option<Vec<u8>> {
    use std::net::IpAddr;
    let mut b = Vec::with_capacity(16 + 36);
    b.extend_from_slice(sentin8::tls::proxy_protocol::PROXY_V2_SIGNATURE);
    b.push(0x21); // version 2, command PROXY
    match (client.ip(), destination.ip()) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            b.push(0x11); // AF_INET, STREAM
            b.extend_from_slice(&12u16.to_be_bytes());
            b.extend_from_slice(&src.octets());
            b.extend_from_slice(&dst.octets());
            b.extend_from_slice(&client.port().to_be_bytes());
            b.extend_from_slice(&destination.port().to_be_bytes());
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            b.push(0x21); // AF_INET6, STREAM
            b.extend_from_slice(&36u16.to_be_bytes());
            b.extend_from_slice(&src.octets());
            b.extend_from_slice(&dst.octets());
            b.extend_from_slice(&client.port().to_be_bytes());
            b.extend_from_slice(&destination.port().to_be_bytes());
        }
        _ => return None, // mixed families cannot be expressed in one header
    }
    Some(b)
}
