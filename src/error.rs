use thiserror::Error;

/// Unified error type across the `p2p-link` runtime and benchmark suite.
#[derive(Debug, Error)]
pub enum LinkError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("TLS error: {0}")]
    Tls(#[from] rustls::Error),

    #[error("invalid DNS name: {0}")]
    InvalidDnsName(String),

    #[error("protocol error: {0}")]
    Protocol(String),

    #[error("authentication failed")]
    AuthFailed,

    #[error("peer offline or unavailable: {0}")]
    PeerOffline(String),

    #[error("configuration error: {0}")]
    Config(String),

    #[error("timeout: {0}")]
    Timeout(String),

    #[error("port {0} is not allowed")]
    PortDenied(u16),

    #[error("socks5 error: {0}")]
    Socks5(String),

    #[error("command failed: {0}")]
    Command(String),
}

pub type Result<T> = std::result::Result<T, LinkError>;
