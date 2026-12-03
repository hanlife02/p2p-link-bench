use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

use crate::config::ClientConfig;
use crate::error::{LinkError, Result};
use crate::platform::{
    bind_ipv6_p2p_listener, discover_physical_nic, is_loopback_host, set_tcp_low_latency,
};
use crate::protocol::{
    random_session_id, read_json_line, send_json_line, AckMsg, WireMsg, MAX_JSON_LINE_BYTES,
};
use crate::trojan::{dial_signal, SignalStream};

/// Connection path selected across Tier 1 -> Tier 2 -> Tier 3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectMode {
    DirectIpv6P2p,
    RelayTcp,
    FallbackSocks5,
    FallbackDirect,
}

impl ConnectMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DirectIpv6P2p => "direct-ipv6-p2p",
            Self::RelayTcp => "relay-tcp",
            Self::FallbackSocks5 => "fallback-socks5",
            Self::FallbackDirect => "fallback-direct",
        }
    }
}

/// Unified connected stream returned to SSH/TCP/SOCKS5 proxies.
pub enum PeerStream {
    Tcp(TcpStream),
    Signal(SignalStream),
}

impl AsyncRead for PeerStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            Self::Signal(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for PeerStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_write(cx, buf),
            Self::Signal(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_flush(cx),
            Self::Signal(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            Self::Signal(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

fn vlog(msg: &str) {
    if std::env::var("P2P_LINK_VERBOSE").ok().as_deref() == Some("1") {
        eprintln!("[p2p-link] {msg}");
    }
}

/// Dial a target over a SOCKS5 proxy (`host:port`) without authentication.
pub async fn socks5_connect(
    socks_addr: &str,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
) -> Result<TcpStream> {
    let mut s = tokio::time::timeout(timeout, TcpStream::connect(socks_addr))
        .await
        .map_err(|_| LinkError::Timeout(format!("SOCKS5 connect timeout to {socks_addr}")))??;
    set_tcp_low_latency(&s, 16384);

    s.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut greeting_reply = [0u8; 2];
    s.read_exact(&mut greeting_reply).await?;
    if greeting_reply != [0x05, 0x00] {
        return Err(LinkError::Socks5("SOCKS5 greeting rejected".to_string()));
    }

    let mut req = Vec::with_capacity(8 + target_host.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00]); // VER=5, CMD=CONNECT, RSV=0
    if let Ok(ip) = target_host.parse::<std::net::IpAddr>() {
        match ip {
            std::net::IpAddr::V4(v4) => {
                req.push(0x01);
                req.extend_from_slice(&v4.octets());
            }
            std::net::IpAddr::V6(v6) => {
                req.push(0x04);
                req.extend_from_slice(&v6.octets());
            }
        }
    } else {
        let host_bytes = target_host.as_bytes();
        let len = u8::try_from(host_bytes.len())
            .map_err(|_| LinkError::Socks5("SOCKS5 hostname too long".to_string()))?;
        req.push(0x03);
        req.push(len);
        req.extend_from_slice(host_bytes);
    }
    req.extend_from_slice(&target_port.to_be_bytes());
    s.write_all(&req).await?;

    let mut hdr = [0u8; 4];
    s.read_exact(&mut hdr).await?;
    if hdr[1] != 0x00 {
        return Err(LinkError::Socks5(format!(
            "SOCKS5 CONNECT rejected with status {:#x}",
            hdr[1]
        )));
    }
    match hdr[3] {
        0x01 => {
            let mut b = [0u8; 4];
            s.read_exact(&mut b).await?;
        }
        0x03 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).await?;
            let mut b = vec![0u8; usize::from(l[0])];
            s.read_exact(&mut b).await?;
        }
        0x04 => {
            let mut b = [0u8; 16];
            s.read_exact(&mut b).await?;
        }
        other => {
            return Err(LinkError::Socks5(format!("unknown SOCKS5 ATYP {other}")));
        }
    }
    let mut port_buf = [0u8; 2];
    s.read_exact(&mut port_buf).await?;
    Ok(s)
}

/// Connect to `peer:target_port` via Tier-1 Direct IPv6 P2P -> Tier-2 Relay -> Tier-3 Fallback.
pub async fn connect_to_peer(
    cfg: &ClientConfig,
    peer: &str,
    target_port: u16,
    fallback_host_override: &str,
    fallback_socks_override: &str,
    p2p_timeout: Duration,
) -> Result<(PeerStream, ConnectMode)> {
    let disable_ipv6 =
        cfg.disable_ipv6 || std::env::var("P2P_LINK_NO_IPV6").ok().as_deref() == Some("1");
    let nic = if disable_ipv6 {
        Default::default()
    } else {
        discover_physical_nic()
    };

    let mut cb_ip = if disable_ipv6 {
        String::new()
    } else if !cfg.local_ipv6_override.trim().is_empty() {
        cfg.local_ipv6_override.trim().to_string()
    } else {
        nic.ipv6_secured.unwrap_or_default()
    };

    let mut p2p_listener = None;
    let mut cb_port = 0u16;

    if !cb_ip.is_empty() && !disable_ipv6 {
        let iface = if is_loopback_host(&cb_ip) {
            None
        } else {
            nic.name.as_deref()
        };
        match bind_ipv6_p2p_listener(iface) {
            Ok((listener, port)) => {
                p2p_listener = Some(listener);
                cb_port = port;
            }
            Err(e) => {
                vlog(&format!(
                    "IPv6 listener unavailable ({e}); relying on relay"
                ));
                cb_ip.clear();
            }
        }
    }

    let session_id = random_session_id()?;
    let dial_result = try_p2p_and_relay(
        cfg,
        peer,
        target_port,
        &cb_ip,
        cb_port,
        &session_id,
        p2p_listener,
        p2p_timeout,
    )
    .await;

    if let Ok(connected) = dial_result {
        return Ok(connected);
    } else if let Err(e) = dial_result {
        vlog(&format!(
            "Tier 1/2 failed ({e}); evaluating Tier 3 fallback"
        ));
    }

    let fb_host = if !fallback_host_override.trim().is_empty() {
        fallback_host_override.trim()
    } else {
        cfg.fallback_host.trim()
    };
    let fb_socks = if !fallback_socks_override.trim().is_empty() {
        fallback_socks_override.trim()
    } else {
        cfg.fallback_socks.trim()
    };

    if !fb_host.is_empty() {
        if !fb_socks.is_empty() {
            vlog(&format!(
                "falling back to SOCKS5 {fb_socks} -> {fb_host}:{target_port}"
            ));
            let s = socks5_connect(fb_socks, fb_host, target_port, Duration::from_secs(8)).await?;
            return Ok((PeerStream::Tcp(s), ConnectMode::FallbackSocks5));
        }
        vlog(&format!(
            "falling back to direct TCP {fb_host}:{target_port}"
        ));
        let addr = if fb_host.contains(':') && !fb_host.starts_with('[') {
            format!("[{fb_host}]:{target_port}")
        } else {
            format!("{fb_host}:{target_port}")
        };
        let s = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(&addr))
            .await
            .map_err(|_| LinkError::Timeout(format!("fallback direct timeout to {addr}")))??;
        set_tcp_low_latency(&s, 16384);
        return Ok((PeerStream::Tcp(s), ConnectMode::FallbackDirect));
    }

    Err(LinkError::PeerOffline(format!(
        "failed to connect to peer={peer} port={target_port} across all tiers"
    )))
}

#[allow(clippy::too_many_arguments)]
async fn try_p2p_and_relay(
    cfg: &ClientConfig,
    peer: &str,
    target_port: u16,
    cb_ip: &str,
    cb_port: u16,
    session_id: &str,
    p2p_listener: Option<tokio::net::TcpListener>,
    p2p_timeout: Duration,
) -> Result<(PeerStream, ConnectMode)> {
    let mut sig = dial_signal(&cfg.dial, Duration::from_secs(3)).await?;
    send_json_line(
        &mut sig,
        &WireMsg::Dial {
            peer: peer.to_string(),
            target_port,
            callback_ip: cb_ip.to_string(),
            callback_port: cb_port,
            session_id: session_id.to_string(),
            token: cfg.dial.auth_token.clone(),
        },
    )
    .await?;

    vlog(&format!(
        "sent DIAL peer={peer} port={target_port} cb=[{cb_ip}]:{cb_port}"
    ));

    let total_wait = p2p_timeout.max(Duration::from_secs(5));
    let deadline = tokio::time::sleep(total_wait);
    tokio::pin!(deadline);

    let mut sig_line_buf = Vec::with_capacity(256);
    let mut byte = [0u8; 1];

    loop {
        tokio::select! {
            accept_res = async {
                match p2p_listener.as_ref() {
                    Some(l) => l.accept().await,
                    None => std::future::pending().await,
                }
            } => {
                let (mut incoming, _) = accept_res?;
                set_tcp_low_latency(&incoming, 16384);
                let hello = tokio::time::timeout(
                    Duration::from_millis(800),
                    read_json_line::<_, WireMsg>(&mut incoming),
                )
                .await;

                if let Ok(Ok(Some(WireMsg::P2pHello { session_id: rx_sid }))) = hello {
                    if rx_sid == session_id {
                        send_json_line(&mut incoming, &AckMsg::ok()).await?;
                        vlog(&format!("connected via direct-ipv6-p2p -> peer={peer}"));
                        return Ok((PeerStream::Tcp(incoming), ConnectMode::DirectIpv6P2p));
                    }
                }
            }
            read_res = sig.read(&mut byte) => {
                let n = read_res?;
                if n == 0 {
                    return Err(LinkError::Protocol("signaling closed without relay ack".to_string()));
                }
                if byte[0] == b'\n' {
                    let line = std::str::from_utf8(&sig_line_buf)
                        .map_err(|e| LinkError::Protocol(e.to_string()))?
                        .trim();
                    if !line.is_empty() {
                        let ack: AckMsg = serde_json::from_str(line)?;
                        if ack.ok {
                            vlog(&format!("connected via relay-tcp -> peer={peer}"));
                            return Ok((PeerStream::Signal(sig), ConnectMode::RelayTcp));
                        }
                        return Err(LinkError::PeerOffline(
                            ack.error.unwrap_or_else(|| "signaling rejected DIAL".to_string()),
                        ));
                    }
                    sig_line_buf.clear();
                } else {
                    if sig_line_buf.len() >= MAX_JSON_LINE_BYTES {
                        return Err(LinkError::Protocol("signaling ack exceeded max line".to_string()));
                    }
                    sig_line_buf.push(byte[0]);
                }
            }
            () = &mut deadline => {
                return Err(LinkError::Timeout("timed out waiting for P2P or relay".to_string()));
            }
        }
    }
}
