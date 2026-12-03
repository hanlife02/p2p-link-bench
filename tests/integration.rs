use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

use p2p_link::agent::PeerAgent;
use p2p_link::config::{AgentConfig, ClientConfig, SignalDialConfig, SignalMode};
use p2p_link::connector::{connect_to_peer, socks5_connect, ConnectMode};
use p2p_link::error::Result;
use p2p_link::proxy::handle_socks5_client;
use p2p_link::signal::SignalServer;

async fn spawn_echo_server() -> Result<(u16, watch::Sender<bool>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let (tx, mut rx) = watch::channel(false);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                res = listener.accept() => {
                    if let Ok((mut s, _)) = res {
                        tokio::spawn(async move {
                            let mut buf = [0u8; 4096];
                            while let Ok(n) = s.read(&mut buf).await {
                                if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        });
                    }
                }
                _ = rx.changed() => {
                    if *rx.borrow() {
                        break;
                    }
                }
            }
        }
    });
    Ok((port, tx))
}

async fn start_signal_and_agent(
    peer: &str,
    token: &str,
    allowed_ports: Vec<u16>,
) -> Result<(u16, watch::Sender<bool>)> {
    let server = SignalServer::bind("127.0.0.1", 0, token.to_string()).await?;
    let sig_port = server.local_port();
    let (tx, rx) = watch::channel(false);

    let srv_rx = rx.clone();
    tokio::spawn(async move {
        let _ = server.serve_until(srv_rx).await;
    });

    let agent = PeerAgent::new(AgentConfig {
        peer: peer.to_string(),
        allowed_ports,
        dial: SignalDialConfig {
            auth_token: token.to_string(),
            signal_mode: SignalMode::Direct,
            signal_host: "127.0.0.1".to_string(),
            signal_port: sig_port,
            trojan_host: String::new(),
            trojan_port: 9090,
            trojan_sni: String::new(),
            trojan_skip_verify: false,
            trojan_password: String::new(),
        },
    })?;

    let ag_rx = rx.clone();
    tokio::spawn(async move {
        let _ = agent.run_until(ag_rx).await;
    });

    Ok((sig_port, tx))
}

fn make_client_cfg(
    sig_port: u16,
    token: &str,
    v6_override: &str,
    disable_v6: bool,
) -> ClientConfig {
    ClientConfig {
        dial: SignalDialConfig {
            auth_token: token.to_string(),
            signal_mode: SignalMode::Direct,
            signal_host: "127.0.0.1".to_string(),
            signal_port: sig_port,
            trojan_host: String::new(),
            trojan_port: 9090,
            trojan_sni: String::new(),
            trojan_skip_verify: false,
            trojan_password: String::new(),
        },
        fallback_socks: String::new(),
        fallback_host: String::new(),
        local_ipv6_override: v6_override.to_string(),
        disable_ipv6: disable_v6,
    }
}

async fn connect_with_retry(
    cfg: &ClientConfig,
    peer: &str,
    port: u16,
) -> Result<(p2p_link::connector::PeerStream, ConnectMode)> {
    let mut last_err = None;
    for _ in 0..20 {
        match connect_to_peer(cfg, peer, port, "", "", Duration::from_secs(2)).await {
            Ok(ok) => return Ok(ok),
            Err(e) => {
                last_err = Some(e);
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
    Err(last_err.unwrap_or_else(|| p2p_link::error::LinkError::PeerOffline(peer.to_string())))
}

#[tokio::test]
async fn tier1_direct_ipv6_p2p_callback() -> Result<()> {
    let (echo_port, stop_echo) = spawn_echo_server().await?;
    let (sig_port, stop_mesh) =
        start_signal_and_agent("peer-v6", "tok-secret-1", vec![echo_port]).await?;
    let cfg = make_client_cfg(sig_port, "tok-secret-1", "::1", false);

    let (mut stream, mode) = connect_with_retry(&cfg, "peer-v6", echo_port).await?;
    assert_eq!(mode, ConnectMode::DirectIpv6P2p);

    stream.write_all(b"ping-direct-ipv6").await?;
    stream.flush().await?;
    let mut buf = [0u8; 16];
    stream.read_exact(&mut buf).await?;
    assert_eq!(&buf, b"ping-direct-ipv6");

    let _ = stop_mesh.send(true);
    let _ = stop_echo.send(true);
    Ok(())
}

#[tokio::test]
async fn tier2_automatic_relay_fallback() -> Result<()> {
    let (echo_port, stop_echo) = spawn_echo_server().await?;
    let (sig_port, stop_mesh) =
        start_signal_and_agent("peer-relay", "tok-secret-2", vec![echo_port]).await?;
    let cfg = make_client_cfg(sig_port, "tok-secret-2", "", true);

    let (mut stream, mode) = connect_with_retry(&cfg, "peer-relay", echo_port).await?;
    assert_eq!(mode, ConnectMode::RelayTcp);

    stream.write_all(b"ping-relay-tcp").await?;
    stream.flush().await?;
    let mut buf = [0u8; 14];
    stream.read_exact(&mut buf).await?;
    assert_eq!(&buf, b"ping-relay-tcp");

    let _ = stop_mesh.send(true);
    let _ = stop_echo.send(true);
    Ok(())
}

#[tokio::test]
async fn disallowed_port_and_bad_token_rejected() -> Result<()> {
    let (echo_port, stop_echo) = spawn_echo_server().await?;
    let (sig_port, stop_mesh) =
        start_signal_and_agent("peer-guard", "tok-right", vec![echo_port]).await?;

    // Wait until agent is confirmed registered via a valid port check.
    let good_cfg = make_client_cfg(sig_port, "tok-right", "::1", false);
    let _ = connect_with_retry(&good_cfg, "peer-guard", echo_port).await?;

    // Disallowed target port must fail.
    let denied = connect_to_peer(
        &good_cfg,
        "peer-guard",
        echo_port + 1,
        "",
        "",
        Duration::from_secs(2),
    )
    .await;
    assert!(denied.is_err());

    // Wrong signaling token must be rejected immediately.
    let bad_cfg = make_client_cfg(sig_port, "tok-wrong", "::1", false);
    let unauth = connect_to_peer(
        &bad_cfg,
        "peer-guard",
        echo_port,
        "",
        "",
        Duration::from_secs(2),
    )
    .await;
    assert!(unauth.is_err());

    let _ = stop_mesh.send(true);
    let _ = stop_echo.send(true);
    Ok(())
}

#[tokio::test]
async fn socks5_proxy_over_p2p() -> Result<()> {
    let (echo_port, stop_echo) = spawn_echo_server().await?;
    let (sig_port, stop_mesh) =
        start_signal_and_agent("peer-socks", "tok-socks", vec![echo_port]).await?;
    let cfg = Arc::new(make_client_cfg(sig_port, "tok-socks", "::1", false));

    // Ensure agent registration is active first.
    let _ = connect_with_retry(&cfg, "peer-socks", echo_port).await?;

    let socks_listener = TcpListener::bind("127.0.0.1:0").await?;
    let socks_addr: SocketAddr = socks_listener.local_addr()?;

    let cfg_srv = Arc::clone(&cfg);
    let srv_handle = tokio::spawn(async move {
        if let Ok((cli, _)) = socks_listener.accept().await {
            let _ = handle_socks5_client(cli, cfg_srv, "peer-socks", "", "").await;
        }
    });

    let mut cli = socks5_connect(
        &socks_addr.to_string(),
        "127.0.0.1",
        echo_port,
        Duration::from_secs(4),
    )
    .await?;
    cli.write_all(b"via-socks5-p2p").await?;
    cli.flush().await?;
    let mut buf = [0u8; 14];
    cli.read_exact(&mut buf).await?;
    assert_eq!(&buf, b"via-socks5-p2p");
    drop(cli);

    let _ = srv_handle.await;
    let _ = stop_mesh.send(true);
    let _ = stop_echo.send(true);
    Ok(())
}
