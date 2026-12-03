use std::fs;
use std::path::Path;

use serde::{de::DeserializeOwned, Deserialize, Serialize};

use crate::error::{LinkError, Result};

/// Signaling transport mode between endpoint and signaling hub.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SignalMode {
    Trojan,
    #[default]
    Direct,
}

fn default_signal_host() -> String {
    "127.0.0.1".to_string()
}

const fn default_signal_port() -> u16 {
    9443
}

const fn default_trojan_port() -> u16 {
    9090
}

fn default_allowed_ports() -> Vec<u16> {
    vec![22, 5900]
}

fn default_stun_host() -> String {
    "stun.cloudflare.com".to_string()
}

fn default_dns_resolver() -> String {
    "223.5.5.5".to_string()
}

fn default_video_rates_p2p() -> Vec<u32> {
    vec![3, 15, 30]
}

fn default_video_rates_relay() -> Vec<u32> {
    vec![3, 8]
}

const fn default_bw_seconds() -> f64 {
    3.0
}

const fn default_peer_socks_port() -> u16 {
    7890
}

/// Configuration for the signaling & relay server (`p2p-link signal`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignalServerConfig {
    #[serde(default = "default_signal_host")]
    pub listen_host: String,
    #[serde(default = "default_signal_port")]
    pub listen_port: u16,
    pub auth_token: String,
}

/// Shared signaling dial parameters used by both `AgentConfig` and `ClientConfig`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignalDialConfig {
    pub auth_token: String,
    #[serde(default)]
    pub signal_mode: SignalMode,
    #[serde(default = "default_signal_host")]
    pub signal_host: String,
    #[serde(default = "default_signal_port")]
    pub signal_port: u16,
    #[serde(default)]
    pub trojan_host: String,
    #[serde(default = "default_trojan_port")]
    pub trojan_port: u16,
    #[serde(default)]
    pub trojan_sni: String,
    #[serde(default)]
    pub trojan_skip_verify: bool,
    #[serde(default)]
    pub trojan_password: String,
}

/// Configuration for the target host agent (`p2p-link agent`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentConfig {
    pub peer: String,
    #[serde(default = "default_allowed_ports")]
    pub allowed_ports: Vec<u16>,
    #[serde(flatten)]
    pub dial: SignalDialConfig,
}

/// Configuration for client commands (`ssh-proxy`, `forward`, `socks5`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientConfig {
    #[serde(flatten)]
    pub dial: SignalDialConfig,
    #[serde(default)]
    pub fallback_socks: String,
    #[serde(default)]
    pub fallback_host: String,
    #[serde(default)]
    pub local_ipv6_override: String,
    #[serde(default)]
    pub disable_ipv6: bool,
}

/// Configuration for environment probing and transport benchmarking (`p2p-link env` / `bench`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchConfig {
    pub peer_ssh: String,
    #[serde(default)]
    pub peer_tailscale_ip: String,
    #[serde(default)]
    pub relay_label: String,
    #[serde(default)]
    pub relay_host: String,
    #[serde(default = "default_trojan_port")]
    pub relay_port: u16,
    #[serde(default)]
    pub relay_sni: String,
    #[serde(default)]
    pub relay_password_env: String,
    #[serde(default)]
    pub relay_password_cmd: String,
    #[serde(default = "default_peer_socks_port")]
    pub peer_socks_port: u16,
    #[serde(default)]
    pub peer_mihomo_sock: String,
    #[serde(default = "default_stun_host")]
    pub stun_host: String,
    #[serde(default = "default_dns_resolver")]
    pub dns_resolver: String,
    #[serde(default = "default_video_rates_p2p")]
    pub video_rates_p2p: Vec<u32>,
    #[serde(default = "default_video_rates_relay")]
    pub video_rates_relay: Vec<u32>,
    #[serde(default = "default_bw_seconds")]
    pub bw_seconds: f64,
}

/// Read and deserialize a JSON config file.
pub fn load_json_file<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let raw = fs::read_to_string(path)
        .map_err(|e| LinkError::Config(format!("failed to read config {}: {e}", path.display())))?;
    serde_json::from_str(&raw)
        .map_err(|e| LinkError::Config(format!("invalid JSON in {}: {e}", path.display())))
}

impl SignalDialConfig {
    /// Validate required fields before attempting a signaling connection.
    pub fn validate(&self) -> Result<()> {
        if self.auth_token.trim().is_empty() {
            return Err(LinkError::Config(
                "auth_token must not be empty".to_string(),
            ));
        }
        if self.signal_mode == SignalMode::Trojan {
            if self.trojan_host.trim().is_empty() {
                return Err(LinkError::Config(
                    "trojan_host is required when signal_mode is \"trojan\"".to_string(),
                ));
            }
            if self.trojan_password.is_empty() {
                return Err(LinkError::Config(
                    "trojan_password is required when signal_mode is \"trojan\"".to_string(),
                ));
            }
        }
        Ok(())
    }
}
