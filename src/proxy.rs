use std::net::Ipv6Addr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::config::ClientConfig;
use crate::connector::{connect_to_peer, PeerStream};
use crate::error::{LinkError, Result};
use crate::platform::set_tcp_low_latency;

/// Run `ssh -W` style `ProxyCommand` over P2P-first multi-tier connection.
pub async fn run_ssh_proxy(
    cfg: &ClientConfig,
    peer: &str,
    target_port: u16,
    fallback_host: &str,
    fallback_socks: &str,
) -> Result<()> {
    let (stream, _mode) = connect_to_peer(
        cfg,
        peer,
        target_port,
        fallback_host,
        fallback_socks,
        Duration::from_millis(2500),
    )
    .await?;

    splice_stdio_and_peer(stream).await
}

async fn splice_stdio_and_peer(stream: PeerStream) -> Result<()> {
    let (mut peer_rd, mut peer_wr) = tokio::io::split(stream);
    let mut stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();

    let c2s_handle = tokio::spawn(async move {
        let res = tokio::io::copy(&mut stdin, &mut peer_wr).await;
        let _ = peer_wr.shutdown().await;
        res
    });

    let s2c_res = tokio::io::copy(&mut peer_rd, &mut stdout).await;
    let _ = stdout.flush().await;
    c2s_handle.abort();

    if let Err(e) = s2c_res {
        if e.kind() != std::io::ErrorKind::BrokenPipe {
            return Err(e.into());
        }
    }
    Ok(())
}

/// Listen locally and forward every accepted TCP stream to `peer:target_port`.
pub async fn run_forward(
    cfg: Arc<ClientConfig>,
    peer: String,
    target_port: u16,
    listen_addr: &str,
    fallback_host: String,
    fallback_socks: String,
) -> Result<()> {
    let listener = TcpListener::bind(listen_addr).await?;
    eprintln!("[p2p-link] forwarding {listen_addr} -> peer={peer}:{target_port}");

    loop {
        let (mut cli, _) = listener.accept().await?;
        set_tcp_low_latency(&cli, 16384);
        let cfg = Arc::clone(&cfg);
        let peer = peer.clone();
        let fb_host = fallback_host.clone();
        let fb_socks = fallback_socks.clone();
        let listen_label = listen_addr.to_string();

        tokio::spawn(async move {
            match connect_to_peer(
                &cfg,
                &peer,
                target_port,
                &fb_host,
                &fb_socks,
                Duration::from_millis(2500),
            )
            .await
            {
                Ok((mut remote, mode)) => {
                    eprintln!("[p2p-link] accepted {listen_label} -> {}", mode.as_str());
                    let _ = tokio::io::copy_bidirectional(&mut cli, &mut remote).await;
                }
                Err(e) => {
                    eprintln!("[p2p-link] forward error: {e}");
                }
            }
        });
    }
}

/// Listen as a local SOCKS5 proxy whose destinations connect via `peer` over `p2p-link`.
pub async fn run_socks5(
    cfg: Arc<ClientConfig>,
    peer: String,
    listen_addr: &str,
    fallback_host: String,
    fallback_socks: String,
) -> Result<()> {
    let listener = TcpListener::bind(listen_addr).await?;
    eprintln!("[p2p-link] socks5 listening on {listen_addr} -> peer={peer}");

    loop {
        let (cli, _) = listener.accept().await?;
        set_tcp_low_latency(&cli, 16384);
        let cfg = Arc::clone(&cfg);
        let peer = peer.clone();
        let fb_host = fallback_host.clone();
        let fb_socks = fallback_socks.clone();

        tokio::spawn(async move {
            if let Err(e) = handle_socks5_client(cli, cfg, &peer, &fb_host, &fb_socks).await {
                eprintln!("[p2p-link] socks5 client error: {e}");
            }
        });
    }
}

/// Handle a single SOCKS5 CONNECT session (no auth), returning `(dst_host, dst_port)` connection via peer.
pub async fn handle_socks5_client(
    mut cli: TcpStream,
    cfg: Arc<ClientConfig>,
    peer: &str,
    fallback_host: &str,
    fallback_socks: &str,
) -> Result<()> {
    let mut greet_hdr = [0u8; 2];
    cli.read_exact(&mut greet_hdr).await?;
    if greet_hdr[0] != 0x05 {
        return Err(LinkError::Socks5(format!(
            "unsupported SOCKS version {}",
            greet_hdr[0]
        )));
    }
    let mut methods = vec![0u8; usize::from(greet_hdr[1])];
    cli.read_exact(&mut methods).await?;
    if !methods.contains(&0x00) {
        let _ = cli.write_all(&[0x05, 0xFF]).await;
        return Err(LinkError::Socks5(
            "client does not offer NO AUTH".to_string(),
        ));
    }
    cli.write_all(&[0x05, 0x00]).await?;

    let mut req_hdr = [0u8; 4];
    cli.read_exact(&mut req_hdr).await?;
    if req_hdr[0] != 0x05 || req_hdr[1] != 0x01 {
        let _ = cli
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Err(LinkError::Socks5(format!(
            "only CONNECT command supported (got {})",
            req_hdr[1]
        )));
    }

    match req_hdr[3] {
        0x01 => {
            let mut b = [0u8; 4];
            cli.read_exact(&mut b).await?;
        }
        0x03 => {
            let mut l = [0u8; 1];
            cli.read_exact(&mut l).await?;
            let mut b = vec![0u8; usize::from(l[0])];
            cli.read_exact(&mut b).await?;
        }
        0x04 => {
            let mut b = [0u8; 16];
            cli.read_exact(&mut b).await?;
            let _ = Ipv6Addr::from(b);
        }
        atyp => {
            let _ = cli
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(LinkError::Socks5(format!("unsupported ATYP {atyp}")));
        }
    }

    let mut port_buf = [0u8; 2];
    cli.read_exact(&mut port_buf).await?;
    let target_port = u16::from_be_bytes(port_buf);

    match connect_to_peer(
        &cfg,
        peer,
        target_port,
        fallback_host,
        fallback_socks,
        Duration::from_millis(2500),
    )
    .await
    {
        Ok((mut remote, _mode)) => {
            cli.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            let _ = tokio::io::copy_bidirectional(&mut cli, &mut remote).await;
            Ok(())
        }
        Err(e) => {
            let _ = cli
                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            Err(e)
        }
    }
}
