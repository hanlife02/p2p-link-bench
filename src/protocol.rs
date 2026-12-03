use std::fmt;

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::{LinkError, Result};

pub const MAX_JSON_LINE_BYTES: usize = 8192;

/// Closed wire protocol messages exchanged over newline-delimited JSON lines.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op")]
pub enum WireMsg {
    #[serde(rename = "REGISTER")]
    Register { peer: String, token: String },

    #[serde(rename = "PING")]
    Ping,

    #[serde(rename = "PONG")]
    Pong,

    #[serde(rename = "DIAL")]
    Dial {
        peer: String,
        target_port: u16,
        #[serde(default)]
        callback_ip: String,
        #[serde(default)]
        callback_port: u16,
        #[serde(default)]
        session_id: String,
        token: String,
    },

    #[serde(rename = "INCOMING")]
    Incoming {
        session_id: String,
        target_port: u16,
        #[serde(default)]
        callback_ip: String,
        #[serde(default)]
        callback_port: u16,
    },

    #[serde(rename = "RELAY_ACCEPT")]
    RelayAccept { session_id: String, token: String },

    #[serde(rename = "P2P_HELLO")]
    P2pHello { session_id: String },
}

/// Generic acknowledgement / status reply line.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AckMsg {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
}

impl AckMsg {
    pub fn ok() -> Self {
        Self {
            ok: true,
            error: None,
            mode: None,
        }
    }

    pub fn ok_mode(mode: &str) -> Self {
        Self {
            ok: true,
            error: None,
            mode: Some(mode.to_string()),
        }
    }

    pub fn err(msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            error: Some(msg.into()),
            mode: None,
        }
    }
}

/// Serialize `msg` as a single compact JSON line terminated by `\n` and flush.
pub async fn send_json_line<W, T>(writer: &mut W, msg: &T) -> Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let mut bytes = serde_json::to_vec(msg)?;
    bytes.push(b'\n');
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

/// Read one `\n`-delimited JSON object byte-by-byte so zero payload bytes past `\n` are consumed.
/// Returns `Ok(None)` on clean EOF before any bytes are read.
pub async fn read_json_line<R, T>(reader: &mut R) -> Result<Option<T>>
where
    R: AsyncRead + Unpin,
    T: for<'de> Deserialize<'de>,
{
    let mut buf = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    while buf.len() < MAX_JSON_LINE_BYTES {
        let n = reader.read(&mut byte).await?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            let val = serde_json::from_slice::<T>(&buf)?;
            return Ok(Some(val));
        }
        if byte[0] == b'\n' {
            let trimmed = buf
                .iter()
                .position(|b| !b.is_ascii_whitespace())
                .map(|start| {
                    let end = buf
                        .iter()
                        .rposition(|b| !b.is_ascii_whitespace())
                        .map_or(start, |e| e + 1);
                    &buf[start..end]
                })
                .unwrap_or(&[]);
            if trimmed.is_empty() {
                buf.clear();
                continue;
            }
            let val = serde_json::from_slice::<T>(trimmed)?;
            return Ok(Some(val));
        }
        buf.push(byte[0]);
    }
    Err(LinkError::Protocol(format!(
        "JSON line exceeded {MAX_JSON_LINE_BYTES} bytes"
    )))
}

/// Constant-time token verification using `subtle::ConstantTimeEq`.
pub fn verify_token(provided: &str, expected: &str) -> bool {
    let a = provided.as_bytes();
    let b = expected.as_bytes();
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// Generate a 32-character lowercase hexadecimal session identifier using OS CSPRNG.
pub fn random_session_id() -> Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes)
        .map_err(|e| LinkError::Protocol(format!("OS CSPRNG failure: {e}")))?;
    Ok(bytes_to_hex(&bytes))
}

pub fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use tokio::io::{duplex, AsyncReadExt};

    use super::*;

    #[tokio::test]
    async fn json_line_preserves_trailing_raw_bytes() -> Result<()> {
        let (mut tx, mut rx) = duplex(1024);
        send_json_line(
            &mut tx,
            &WireMsg::P2pHello {
                session_id: "abc123".to_string(),
            },
        )
        .await?;
        tx.write_all(b"SSH-2.0-OpenSSH_test\r\n").await?;
        tx.flush().await?;

        let msg: Option<WireMsg> = read_json_line(&mut rx).await?;
        assert_eq!(
            msg,
            Some(WireMsg::P2pHello {
                session_id: "abc123".to_string()
            })
        );

        let mut rest = [0u8; 22];
        rx.read_exact(&mut rest).await?;
        assert_eq!(&rest, b"SSH-2.0-OpenSSH_test\r\n");
        Ok(())
    }

    #[test]
    fn constant_time_token_check() {
        assert!(verify_token("secret-token", "secret-token"));
        assert!(!verify_token("secret-token", "secret-tokeN"));
        assert!(!verify_token("short", "longer-token"));
    }

    #[test]
    fn session_id_has_32_hex_chars() -> Result<()> {
        let sid = random_session_id()?;
        assert_eq!(sid.len(), 32);
        assert!(sid.chars().all(|c| c.is_ascii_hexdigit()));
        Ok(())
    }
}
