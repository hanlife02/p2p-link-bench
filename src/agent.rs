use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::net::TcpStream;
use tokio::sync::watch;

use crate::config::AgentConfig;
use crate::error::{LinkError, Result};
use crate::platform::{
    connect_tcp_bound, discover_physical_nic, is_loopback_host, set_tcp_low_latency,
};
use crate::protocol::{read_json_line, send_json_line, AckMsg, WireMsg};
use crate::trojan::dial_signal;

/// Peer agent daemon running on the target machine (`mini`).
pub struct PeerAgent {
    cfg: Arc<AgentConfig>,
}

impl PeerAgent {
    pub fn new(cfg: AgentConfig) -> Result<Self> {
        cfg.dial.validate()?;
        if cfg.peer.trim().is_empty() {
            return Err(LinkError::Config("peer name must not be empty".to_string()));
        }
        Ok(Self { cfg: Arc::new(cfg) })
    }

    /// Run reconnect + heartbeat + incoming session loop until `shutdown` signals `true`.
    pub async fn run_until(&self, mut shutdown: watch::Receiver<bool>) -> Result<()> {
        loop {
            if *shutdown.borrow() {
                break;
            }
            if let Err(e) = self.run_once(&mut shutdown).await {
                eprintln!("[agent] connection error: {e}; reconnecting in 2s");
            }
            tokio::select! {
                () = tokio::time::sleep(Duration::from_secs(2)) => {}
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    pub async fn run_forever(cfg: AgentConfig) -> Result<()> {
        let agent = Self::new(cfg)?;
        let (tx, rx) = watch::channel(false);
        tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            let _ = tx.send(true);
        });
        agent.run_until(rx).await
    }

    async fn run_once(&self, shutdown: &mut watch::Receiver<bool>) -> Result<()> {
        let mut sig = dial_signal(&self.cfg.dial, Duration::from_secs(6)).await?;
        send_json_line(
            &mut sig,
            &WireMsg::Register {
                peer: self.cfg.peer.clone(),
                token: self.cfg.dial.auth_token.clone(),
            },
        )
        .await?;

        let ack: Option<AckMsg> =
            tokio::time::timeout(Duration::from_secs(6), read_json_line(&mut sig))
                .await
                .map_err(|_| LinkError::Timeout("register ack timeout".to_string()))??;
        let Some(ack) = ack else {
            return Err(LinkError::Protocol(
                "signaling closed during register".to_string(),
            ));
        };
        if !ack.ok {
            return Err(LinkError::Protocol(
                ack.error.unwrap_or_else(|| "register rejected".to_string()),
            ));
        }

        eprintln!(
            "[agent] connected to signaling mode={:?} peer={}",
            self.cfg.dial.signal_mode, self.cfg.peer
        );

        let mut last_pong = Instant::now();
        let mut ping_interval = tokio::time::interval(Duration::from_secs(20));
        ping_interval.tick().await; // Skip immediate initial tick.

        let mut line_buf = Vec::with_capacity(256);
        let mut byte = [0u8; 1];

        loop {
            tokio::select! {
                res = tokio::io::AsyncReadExt::read(&mut sig, &mut byte) => {
                    let n = res?;
                    if n == 0 {
                        return Err(LinkError::Protocol("signaling EOF".to_string()));
                    }
                    if byte[0] == b'\n' {
                        let line = std::str::from_utf8(&line_buf)
                            .map_err(|e| LinkError::Protocol(e.to_string()))?
                            .trim();
                        if !line.is_empty() {
                            let msg: WireMsg = serde_json::from_str(line)?;
                            match msg {
                                WireMsg::Pong => {
                                    last_pong = Instant::now();
                                }
                                WireMsg::Incoming {
                                    session_id,
                                    target_port,
                                    callback_ip,
                                    callback_port,
                                } => {
                                    let cfg = Arc::clone(&self.cfg);
                                    tokio::spawn(async move {
                                        if let Err(e) = handle_incoming(
                                            cfg,
                                            session_id,
                                            target_port,
                                            callback_ip,
                                            callback_port,
                                        ).await {
                                            eprintln!("[agent] session failed: {e}");
                                        }
                                    });
                                }
                                _ => {}
                            }
                        }
                        line_buf.clear();
                    } else {
                        if line_buf.len() >= crate::protocol::MAX_JSON_LINE_BYTES {
                            return Err(LinkError::Protocol("incoming JSON line too large".to_string()));
                        }
                        line_buf.push(byte[0]);
                    }
                }
                _ = ping_interval.tick() => {
                    if last_pong.elapsed() > Duration::from_secs(55) {
                        return Err(LinkError::Timeout("signaling heartbeat timeout".to_string()));
                    }
                    send_json_line(&mut sig, &WireMsg::Ping).await?;
                }
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        return Ok(());
                    }
                }
            }
        }
    }
}

async fn try_p2p_callback(
    session_id: &str,
    callback_ip: &str,
    callback_port: u16,
) -> Result<TcpStream> {
    let ip: IpAddr = callback_ip
        .parse()
        .map_err(|_| LinkError::Protocol(format!("invalid callback IP: {callback_ip}")))?;
    let addr = SocketAddr::new(ip, callback_port);
    let iface = if is_loopback_host(callback_ip) {
        None
    } else {
        discover_physical_nic().name
    };

    let mut stream = tokio::time::timeout(
        Duration::from_secs(2),
        connect_tcp_bound(addr, iface.as_deref()),
    )
    .await
    .map_err(|_| LinkError::Timeout(format!("P2P callback timeout to {addr}")))??;

    send_json_line(
        &mut stream,
        &WireMsg::P2pHello {
            session_id: session_id.to_string(),
        },
    )
    .await?;

    let ack: Option<AckMsg> =
        tokio::time::timeout(Duration::from_secs(2), read_json_line(&mut stream))
            .await
            .map_err(|_| LinkError::Timeout("P2P_HELLO ack timeout".to_string()))??;

    match ack {
        Some(a) if a.ok => Ok(stream),
        _ => Err(LinkError::Protocol("P2P_HELLO rejected".to_string())),
    }
}

async fn handle_incoming(
    cfg: Arc<AgentConfig>,
    session_id: String,
    target_port: u16,
    callback_ip: String,
    callback_port: u16,
) -> Result<()> {
    if !cfg.allowed_ports.contains(&target_port) {
        eprintln!("[agent] rejected disallowed port {target_port}");
        return Err(LinkError::PortDenied(target_port));
    }

    let short = session_id.get(..8).unwrap_or(&session_id);

    // Tier 1: Try Direct IPv6 P2P callback first.
    if !callback_ip.is_empty() && callback_port > 0 {
        match try_p2p_callback(&session_id, &callback_ip, callback_port).await {
            Ok(mut p2p_stream) => {
                eprintln!("[agent] direct-ipv6-p2p -> 127.0.0.1:{target_port} session={short}");
                let mut local = TcpStream::connect(("127.0.0.1", target_port)).await?;
                set_tcp_low_latency(&local, 16384);
                let _ = tokio::io::copy_bidirectional(&mut p2p_stream, &mut local).await;
                return Ok(());
            }
            Err(e) => {
                eprintln!(
                    "[agent] direct callback to [{callback_ip}]:{callback_port} failed ({e}); falling back to relay"
                );
            }
        }
    }

    // Tier 2: Signaling relay fallback.
    let mut relay = dial_signal(&cfg.dial, Duration::from_secs(4)).await?;
    send_json_line(
        &mut relay,
        &WireMsg::RelayAccept {
            session_id: session_id.clone(),
            token: cfg.dial.auth_token.clone(),
        },
    )
    .await?;

    let ack: Option<AckMsg> =
        tokio::time::timeout(Duration::from_secs(4), read_json_line(&mut relay))
            .await
            .map_err(|_| LinkError::Timeout("RELAY_ACCEPT ack timeout".to_string()))??;
    if !matches!(ack, Some(a) if a.ok) {
        return Err(LinkError::Protocol(
            "RELAY_ACCEPT rejected or expired".to_string(),
        ));
    }

    eprintln!("[agent] relay -> 127.0.0.1:{target_port} session={short}");
    let mut local = TcpStream::connect(("127.0.0.1", target_port)).await?;
    set_tcp_low_latency(&local, 16384);
    let _ = tokio::io::copy_bidirectional(&mut relay, &mut local).await;
    Ok(())
}
