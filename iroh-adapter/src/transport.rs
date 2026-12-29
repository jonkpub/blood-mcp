//! Coarse local diagnostics. Never record peer IDs, addresses, requests or tokens.
use super::*;

fn selected(conn: &Connection) -> &'static str {
    let paths = conn.paths();
    match paths.iter().find(|path| path.is_selected()) {
        Some(path) if path.is_ip() => "direct",
        Some(path) if path.is_relay() => "relay",
        _ => "unknown",
    }
}

pub fn sample(conn: &Connection) {
    if std::env::var("BLOOD_MCP_PATH_METRICS").as_deref() == Ok("1") {
        eprintln!("blood_mcp_iroh_stream_start path={}", selected(conn));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use noq::crypto::rustls::HandshakeData;

    #[tokio::test]
    async fn pinned_loopback_hybrid_reuse_and_reconnect() -> Result<()> {
        // Mirror process initialization. Iroh chooses its own preset provider.
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let server = endpoint(SecretKey::generate(), true, true, false).await?;
        let client = endpoint(SecretKey::generate(), false, true, false).await?;
        let addr = EndpointAddr::new(server.id()).with_ip_addr(server.bound_sockets()[0]);
        timeout(DEADLINE, async {
            for _ in 0..2 {
                let (dial, accept) =
                    tokio::join!(connect_peer(&client, addr.clone(), ALPN), async {
                        server.accept().await.unwrap().await
                    });
                let (outgoing, incoming) = (dial?, accept?);
                assert_eq!(incoming.remote_id(), client.id());
                for conn in [&outgoing, &incoming] {
                    let hs = conn
                        .handshake_data()
                        .unwrap()
                        .downcast::<HandshakeData>()
                        .unwrap();
                    assert_eq!(
                        hs.negotiated_key_exchange_group,
                        Some(rustls::NamedGroup::X25519MLKEM768)
                    );
                }
                for i in 0..3u8 {
                    let (mut tx, mut rx) = outgoing.open_bi().await?;
                    tx.write_all(&[i]).await?;
                    tx.finish()?;
                    let (mut reply, mut req) = incoming.accept_bi().await?;
                    assert!(!req.is_0rtt());
                    assert_eq!(req.read_to_end(1).await?, [i]);
                    reply.write_all(&[i]).await?;
                    reply.finish()?;
                    assert_eq!(rx.read_to_end(1).await?, [i]);
                }
                assert_eq!(selected(&outgoing), "direct");
                assert_eq!(selected(&incoming), "direct");
                outgoing.close(0u32.into(), b"done");
                incoming.closed().await;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await??;
        client.close().await;
        server.close().await;
        Ok(())
    }
}
