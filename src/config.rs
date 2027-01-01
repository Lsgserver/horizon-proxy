//! Proxy configuration: `proxy.toml` + `forwarding.secret`.

use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    /// Address to bind the proxy listener on, e.g. "0.0.0.0:25565".
    #[serde(default = "default_bind")]
    pub bind: String,

    /// MOTD shown in the server list. Supports legacy color codes (&a, &l) and section signs.
    #[serde(default = "default_motd")]
    pub motd: String,

    /// Maximum players shown in the server list (and allowed to connect).
    #[serde(default = "default_max_players")]
    pub max_players: u32,

    /// Whether to authenticate players with Microsoft/Mojang (online mode).
    /// When false, any name/UUID is accepted (offline mode).
    #[serde(default = "default_online_mode")]
    pub online_mode: bool,

    /// Compression threshold in bytes. Negative disables compression.
    #[serde(default = "default_compression_threshold")]
    pub compression_threshold: i32,

    /// zlib compression level (0-9, or -1 for default).
    #[serde(default)]
    pub compression_level: i32,

    /// Path to the file containing the Velocity modern forwarding secret.
    /// If absent, a random secret is generated and written on first run.
    #[serde(default = "default_forwarding_secret_file")]
    pub forwarding_secret_file: String,

    /// Backend servers. The first entry is the default.
    #[serde(default)]
    pub servers: Vec<ServerEntry>,

    /// Names of servers to try in order when a player first connects.
    #[serde(default)]
    pub try_servers: Vec<String>,

    /// Whether to enforce that connecting clients use a supported protocol version.
    #[serde(default = "default_true")]
    pub enforce_protocol: bool,

    /// Seconds between keepalive packets sent to clients and backends.
    #[serde(default = "default_keepalive_interval")]
    pub keepalive_interval_secs: u64,

    /// Seconds without a keepalive response before a connection is considered dead.
    #[serde(default = "default_keepalive_timeout")]
    pub keepalive_timeout_secs: u64,

    /// Names of plugins to load (future: dynamic plugin loading).
    #[serde(default)]
    pub plugins: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerEntry {
    pub name: String,
    pub address: String,
}

fn default_bind() -> String {
    "0.0.0.0:25565".into()
}
fn default_motd() -> String {
    "A horizon-proxy server".into()
}
fn default_max_players() -> u32 {
    100
}
fn default_online_mode() -> bool {
    true
}
fn default_compression_threshold() -> i32 {
    256
}
fn default_forwarding_secret_file() -> String {
    "forwarding.secret".into()
}
fn default_true() -> bool {
    true
}
fn default_keepalive_interval() -> u64 {
    15
}
fn default_keepalive_timeout() -> u64 {
    30
}

impl Default for Config {
    fn default() -> Self {
        Self {
            bind: default_bind(),
            motd: default_motd(),
            max_players: default_max_players(),
            online_mode: default_online_mode(),
            compression_threshold: default_compression_threshold(),
            compression_level: -1,
            forwarding_secret_file: default_forwarding_secret_file(),
            servers: vec![ServerEntry {
                name: "lobby".into(),
                address: "127.0.0.1:25566".into(),
            }],
            try_servers: vec!["lobby".into()],
            enforce_protocol: true,
            keepalive_interval_secs: 15,
            keepalive_timeout_secs: 30,
            plugins: vec![],
        }
    }
}

impl Config {
    /// Load `proxy.toml` from `dir`, writing a default one if missing.
    pub fn load(dir: &Path) -> std::io::Result<Self> {
        let path = dir.join("proxy.toml");
        if !path.exists() {
            let default = Config::default();
            let toml_str = toml::to_string_pretty(&default)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
            std::fs::write(&path, toml_str)?;
            tracing::info!("wrote default config to {}", path.display());
            return Ok(default);
        }
        let text = std::fs::read_to_string(&path)?;
        let config: Config = toml::from_str(&text)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        Ok(config)
    }

    /// Load or generate the forwarding secret.
    pub fn load_or_generate_secret(dir: &Path, file_name: &str) -> std::io::Result<Vec<u8>> {
        let path = dir.join(file_name);
        if path.exists() {
            let secret = std::fs::read(&path)?;
            if secret.is_empty() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "forwarding.secret is empty — an empty secret could be signed by anyone",
                ));
            }
            return Ok(secret);
        }
        let mut secret = vec![0u8; 32];
        crate::crypto::random_bytes(&mut secret);
        std::fs::write(&path, &secret)?;
        tracing::info!("generated new forwarding secret at {}", path.display());
        Ok(secret)
    }

    pub fn default_server(&self) -> Option<&ServerEntry> {
        if let Some(first_try) = self.try_servers.first() {
            self.servers.iter().find(|s| &s.name == first_try)
        } else {
            self.servers.first()
        }
    }

    pub fn find_server(&self, name: &str) -> Option<&ServerEntry> {
        self.servers.iter().find(|s| s.name == name)
    }
}

/// Convert legacy color codes (&a, &l, etc.) and section signs to the
/// section-sign format Minecraft expects in MOTD JSON.
pub fn legacy_motd_to_section(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '&' {
            if let Some(&next) = chars.peek() {
                if next.is_ascii_hexdigit() || "lmnokr".contains(next) {
                    out.push('§');
                    out.push(next);
                    chars.next();
                    continue;
                }
            }
            out.push('&');
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_round_trip() {
        let config = Config::default();
        let toml_str = toml::to_string_pretty(&config).unwrap();
        let parsed: Config = toml::from_str(&toml_str).unwrap();
        assert_eq!(parsed.bind, config.bind);
        assert_eq!(parsed.servers.len(), 1);
    }

    #[test]
    fn legacy_color_codes() {
        assert_eq!(legacy_motd_to_section("&aHello &lWorld"), "§aHello §lWorld");
        assert_eq!(legacy_motd_to_section("no codes"), "no codes");
        assert_eq!(legacy_motd_to_section("&x&y"), "&x&y");
    }
}
