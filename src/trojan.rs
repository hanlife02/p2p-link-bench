use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig as RustlsClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
};
use sha2::{Digest, Sha224};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use crate::config::{SignalDialConfig, SignalMode};
use crate::error::{LinkError, Result};
use crate::platform::{
    connect_tcp_bound, discover_physical_nic, is_loopback_host, set_tcp_low_latency,
};
use crate::protocol::bytes_to_hex;

/// Unified signaling/relay stream supporting plain TCP (`direct`) or TLS Trojan tunnel (`trojan`).
pub enum SignalStream {
    Direct(TcpStream),
    Trojan(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for SignalStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Direct(s) => Pin::new(s).poll_read(cx, buf),
            Self::Trojan(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for SignalStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Direct(s) => Pin::new(s).poll_write(cx, buf),
            Self::Trojan(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Direct(s) => Pin::new(s).poll_flush(cx),
            Self::Trojan(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Direct(s) => Pin::new(s).poll_shutdown(cx),
            Self::Trojan(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

#[derive(Debug)]
struct NoCertificateVerification;

impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn build_tls_connector(skip_verify: bool) -> Result<TlsConnector> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = RustlsClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?;

    let cfg = if skip_verify {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification))
            .with_no_client_auth()
    } else {
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        builder.with_root_certificates(roots).with_no_client_auth()
    };

    Ok(TlsConnector::from(Arc::new(cfg)))
}

/// Build a Trojan TCP CONNECT header for `(password, dst_host, dst_port)`.
pub fn encode_trojan_connect_header(
    password: &str,
    dst_host: &str,
    dst_port: u16,
) -> Result<Vec<u8>> {
    let mut hasher = Sha224::new();
    hasher.update(password.as_bytes());
    let pw_hash = bytes_to_hex(&hasher.finalize());

    let mut out = Vec::with_capacity(64 + dst_host.len());
    out.extend_from_slice(pw_hash.as_bytes());
    out.extend_from_slice(b"\r\n\x01"); // CMD=CONNECT

    if let Ok(ip) = dst_host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                out.push(0x01);
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.push(0x04);
                out.extend_from_slice(&v6.octets());
            }
        }
    } else {
        let host_bytes = dst_host.as_bytes();
        let len = u8::try_from(host_bytes.len())
            .map_err(|_| LinkError::Config(format!("Trojan hostname too long: {dst_host}")))?;
        out.push(0x03);
        out.push(len);
        out.extend_from_slice(host_bytes);
    }

    out.extend_from_slice(&dst_port.to_be_bytes());
    out.extend_from_slice(b"\r\n");
    Ok(out)
}

async fn connect_tcp_with_timeout(host: &str, port: u16, timeout: Duration) -> Result<TcpStream> {
    let nic = if is_loopback_host(host) {
        None
    } else {
        discover_physical_nic().name
    };

    let target = format!("{host}:{port}");
    let stream = if let Ok(ip) = host.parse::<IpAddr>() {
        let addr = std::net::SocketAddr::new(ip, port);
        tokio::time::timeout(timeout, connect_tcp_bound(addr, nic.as_deref()))
            .await
            .map_err(|_| LinkError::Timeout(format!("TCP connect timeout to {addr}")))??
    } else {
        tokio::time::timeout(timeout, TcpStream::connect(&target))
            .await
            .map_err(|_| LinkError::Timeout(format!("TCP connect timeout to {target}")))??
    };

    set_tcp_low_latency(&stream, 16384);
    Ok(stream)
}

/// Parameters describing a destination reachable behind a TLS Trojan server.
#[derive(Debug, Clone, Copy)]
pub struct TrojanTarget<'a> {
    pub server_host: &'a str,
    pub server_port: u16,
    pub sni: &'a str,
    pub password: &'a str,
    pub skip_verify: bool,
    pub dst_host: &'a str,
    pub dst_port: u16,
}

async fn connect_trojan_tls(
    target: &TrojanTarget<'_>,
    timeout: Duration,
) -> Result<TlsStream<TcpStream>> {
    let raw = connect_tcp_with_timeout(target.server_host, target.server_port, timeout).await?;
    let sni_str = if target.sni.trim().is_empty() {
        target.server_host
    } else {
        target.sni
    };
    let server_name = ServerName::try_from(sni_str.to_string())
        .map_err(|_| LinkError::InvalidDnsName(sni_str.to_string()))?;
    let connector = build_tls_connector(target.skip_verify)?;
    let mut tls_stream = tokio::time::timeout(timeout, connector.connect(server_name, raw))
        .await
        .map_err(|_| LinkError::Timeout(format!("TLS handshake timeout with {sni_str}")))??;

    let header = encode_trojan_connect_header(target.password, target.dst_host, target.dst_port)?;
    tls_stream.write_all(&header).await?;
    tls_stream.flush().await?;
    Ok(tls_stream)
}

/// Dial the signaling server either directly or through a TLS Trojan relay tunnel.
pub async fn dial_signal(cfg: &SignalDialConfig, timeout: Duration) -> Result<SignalStream> {
    cfg.validate()?;
    match cfg.signal_mode {
        SignalMode::Direct => {
            let stream =
                connect_tcp_with_timeout(&cfg.signal_host, cfg.signal_port, timeout).await?;
            Ok(SignalStream::Direct(stream))
        }
        SignalMode::Trojan => {
            let tls_stream = connect_trojan_tls(
                &TrojanTarget {
                    server_host: &cfg.trojan_host,
                    server_port: cfg.trojan_port,
                    sni: &cfg.trojan_sni,
                    password: &cfg.trojan_password,
                    skip_verify: cfg.trojan_skip_verify,
                    dst_host: &cfg.signal_host,
                    dst_port: cfg.signal_port,
                },
                timeout,
            )
            .await?;
            Ok(SignalStream::Trojan(Box::new(tls_stream)))
        }
    }
}

/// Open a raw TLS Trojan tunnel to an arbitrary destination described by `target`.
pub async fn dial_trojan_target(
    target: &TrojanTarget<'_>,
    timeout: Duration,
) -> Result<TlsStream<TcpStream>> {
    connect_trojan_tls(target, timeout).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trojan_header_ipv4_encoding() -> Result<()> {
        let hdr = encode_trojan_connect_header("pw", "127.0.0.1", 9443)?;
        assert_eq!(&hdr[56..59], b"\r\n\x01");
        assert_eq!(hdr[59], 0x01); // IPv4 ATYP
        assert_eq!(&hdr[60..64], &[127, 0, 0, 1]);
        assert_eq!(&hdr[64..66], &9443u16.to_be_bytes());
        assert_eq!(&hdr[66..68], b"\r\n");
        Ok(())
    }
}
