//! Proxy orchestration: accept clients, handle handshake/status/login,
//! connect to backends, and relay packets with keepalive, switching, and plugins.

use crate::backend::BackendConnection;
use crate::config::Config;
use crate::conn::{ConnError, ConnState, Result};
use crate::crypto;
use crate::forwarding::{ForwardedPlayerInfo, Property};
use crate::login;
use crate::plugin::{
    LoginEvent, PlayerJoinEvent, PlayerLeaveEvent, Plugin, PluginContext, PluginManager,
};
use crate::proto;
use crate::session::{self, RelayConfig};
use crate::status::{self, StatusInfo};
use crate::switch::SwitchRequest;
use crate::wire;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::mpsc;

pub struct Proxy {
    config: Arc<Config>,
    forwarding_secret: Arc<Vec<u8>>,
    online_players: Arc<AtomicU32>,
    plugins: Arc<PluginManager>,
    /// Per-player switch channels: player UUID → switch request sender.
    switch_channels: Arc<tokio::sync::Mutex<std::collections::HashMap<u128, mpsc::Sender<SwitchRequest>>>>,
}

impl Proxy {
    pub fn new(config: Config, forwarding_secret: Vec<u8>) -> Self {
        let online_players = Arc::new(AtomicU32::new(0));
        let ctx = PluginContext {
            online_players: Arc::clone(&online_players),
            server_names: config.servers.iter().map(|s| s.name.clone()).collect(),
        };
        let mut plugin_mgr = PluginManager::new(ctx);

        // Register built-in plugins
        plugin_mgr.register(Arc::new(crate::plugin::LoggingPlugin));

        // Register plugins from config
        for plugin_name in &config.plugins {
            tracing::info!("config requests plugin: {}", plugin_name);
            // Future: load plugins by name from a registry
        }

        Self {
            config: Arc::new(config),
            forwarding_secret: Arc::new(forwarding_secret),
            online_players,
            plugins: Arc::new(plugin_mgr),
            switch_channels: Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new())),
        }
    }

    /// Register an additional plugin at runtime.
    pub fn register_plugin(&mut self, plugin: Arc<dyn Plugin>) {
        Arc::get_mut(&mut self.plugins)
            .expect("cannot register plugins after proxy starts")
            .register(plugin);
    }

    pub async fn run(&self) -> std::io::Result<()> {
        let listener = TcpListener::bind(&self.config.bind).await?;
        tracing::info!("horizon-proxy listening on {}", self.config.bind);
        tracing::info!(
            "online_mode={} compression_threshold={} backends={} plugins={:?}",
            self.config.online_mode,
            self.config.compression_threshold,
            self.config.servers.len(),
            self.plugins.plugin_names()
        );

        loop {
            let (stream, peer_addr) = listener.accept().await?;
            stream.set_nodelay(true)?;
            let proxy = self.clone();
            tokio::spawn(async move {
                if let Err(e) = proxy.handle_connection(stream, peer_addr).await {
                    tracing::debug!("connection from {} ended: {}", peer_addr, e);
                }
            });
        }
    }

    /// Ask a connected player to switch to a different server.
    pub async fn switch_player(&self, uuid: u128, target_server: &str) -> std::result::Result<(), String> {
        let target = self
            .config
            .find_server(target_server)
            .ok_or_else(|| format!("unknown server: {target_server}"))?;

        let channels = self.switch_channels.lock().await;
        let tx = channels
            .get(&uuid)
            .ok_or_else(|| "player not connected".to_owned())?;

        let (response_tx, mut response_rx) = mpsc::channel(1);
        let request = SwitchRequest {
            player_name: String::new(), // filled by relay
            player_uuid: uuid,
            target_server: target.name.clone(),
            target_address: target.address.clone(),
            player_info: ForwardedPlayerInfo {
                version: proto::FORWARDING_VERSION,
                address: String::new(),
                uuid,
                name: String::new(),
                properties: vec![],
            },
            protocol: proto::LATEST_PROTOCOL,
            response_tx,
        };

        tx.send(request)
            .await
            .map_err(|_| "failed to send switch request".to_owned())?;

        match response_rx.recv().await {
            Some(Ok(())) => Ok(()),
            Some(Err(e)) => Err(e),
            None => Err("switch channel closed".into()),
        }
    }
}

impl Clone for Proxy {
    fn clone(&self) -> Self {
        Self {
            config: Arc::clone(&self.config),
            forwarding_secret: Arc::clone(&self.forwarding_secret),
            online_players: Arc::clone(&self.online_players),
            plugins: Arc::clone(&self.plugins),
            switch_channels: Arc::clone(&self.switch_channels),
        }
    }
}

impl Proxy {
    async fn handle_connection(
        &self,
        stream: tokio::net::TcpStream,
        peer_addr: std::net::SocketAddr,
    ) -> Result<()> {
        let (mut reader, mut writer) = stream.into_split();
        let mut state = ConnState::new(-1, self.config.compression_level);

        // 1. Handshake
        let (protocol, _host, _port, intent) =
            login::read_handshake(&mut reader, &mut state).await?;

        if self.config.enforce_protocol && !proto::is_supported(protocol) {
            tracing::warn!("rejecting unsupported protocol {} from {}", protocol, peer_addr);
            login::send_disconnect(&mut writer, &mut state, "Unsupported protocol version")
                .await
                .ok();
            return Ok(());
        }

        match intent {
            proto::intent::STATUS => {
                let info = StatusInfo {
                    motd: crate::config::legacy_motd_to_section(&self.config.motd),
                    max_players: self.config.max_players,
                    online_players: self.online_players.load(Ordering::Relaxed),
                    protocol: proto::LATEST_PROTOCOL,
                    version_name: proto::LATEST_VERSION_NAME.into(),
                };
                status::handle_status(&mut reader, &mut writer, &mut state, &info).await?;
                Ok(())
            }
            proto::intent::LOGIN | proto::intent::TRANSFER => {
                self.handle_login(reader, writer, state, protocol, peer_addr).await
            }
            other => {
                tracing::warn!("unknown handshake intent {} from {}", other, peer_addr);
                Err(ConnError::Malformed("unknown handshake intent"))
            }
        }
    }

    async fn handle_login(
        &self,
        mut reader: tokio::net::tcp::OwnedReadHalf,
        mut writer: tokio::net::tcp::OwnedWriteHalf,
        mut state: ConnState,
        protocol: i32,
        peer_addr: std::net::SocketAddr,
    ) -> Result<()> {
        // 2. Login Start
        let (name, client_uuid) = login::read_login_start(&mut reader, &mut state).await?;
        tracing::info!(
            "login start: {} ({}) from {}",
            name,
            wire::uuid_to_string(client_uuid),
            peer_addr
        );

        // 3. Auth: online mode (X25519 + Microsoft) or offline mode
        let (uuid, properties, session_keys) = if self.config.online_mode {
            match self
                .authenticate_online(&mut reader, &mut writer, &mut state, protocol, &name, peer_addr)
                .await
            {
                Ok(result) => result,
                Err(e) => {
                    tracing::warn!("online auth failed for {}: {}", name, e);
                    login::send_disconnect(&mut writer, &mut state, "Authentication failed")
                        .await
                        .ok();
                    return Ok(());
                }
            }
        } else {
            let offline_uuid = wire::offline_uuid(&name);
            tracing::info!(
                "offline-mode login: {} -> {}",
                name,
                wire::uuid_to_string(offline_uuid)
            );
            (offline_uuid, vec![], None)
        };

        // 3b. Plugin login event
        let mut login_event = LoginEvent {
            name: name.clone(),
            uuid,
            address: peer_addr.ip().to_string(),
            online_mode: self.config.online_mode,
            deny_reason: None,
        };
        if let Some(reason) = self.plugins.fire_login(&mut login_event) {
            tracing::info!("login denied for {}: {}", name, reason);
            login::send_disconnect(&mut writer, &mut state, &reason).await.ok();
            return Ok(());
        }

        // 4. Connect to the default backend
        let backend_entry = self
            .config
            .default_server()
            .ok_or_else(|| ConnError::Malformed("no backend servers configured"))?;
        tracing::info!(
            "connecting to backend {} ({})",
            backend_entry.name,
            backend_entry.address
        );

        let player_info = ForwardedPlayerInfo {
            version: proto::FORWARDING_VERSION,
            address: peer_addr.ip().to_string(),
            uuid,
            name: name.clone(),
            properties: properties.clone(),
        };

        let backend = match BackendConnection::connect(
            &backend_entry.address,
            &name,
            uuid,
            protocol,
            &player_info,
            &self.forwarding_secret,
            self.config.compression_threshold,
            self.config.compression_level,
        )
        .await
        {
            Ok(b) => b,
            Err(e) => {
                tracing::error!("backend connection failed: {}", e);
                login::send_disconnect(&mut writer, &mut state, "Backend server unavailable")
                    .await
                    .ok();
                return Ok(());
            }
        };

        // 5. Finish client login: compression + login success
        let mut options: u8 = 0;
        if self.config.compression_threshold >= 0 {
            login::send_set_compression(&mut writer, &mut state, self.config.compression_threshold)
                .await?;
            options |= crypto::OPTION_COMPRESSION;
        }
        if session_keys.is_some() {
            options |= crypto::OPTION_ENCRYPTION;
        }

        login::send_login_finished(&mut writer, &mut state, uuid, &name, &properties, options)
            .await?;
        login::read_login_acknowledged(&mut reader, &mut state).await?;

        tracing::info!("{} logged in, relaying with backend {}", name, backend_entry.name);
        self.online_players.fetch_add(1, Ordering::Relaxed);

        // Fire join event
        self.plugins.fire_player_join(&PlayerJoinEvent {
            name: name.clone(),
            uuid,
            server: backend_entry.name.clone(),
        });

        // 6. Set up switch channel for this player
        let (switch_tx, switch_rx) = mpsc::channel::<SwitchRequest>(8);
        {
            let mut channels = self.switch_channels.lock().await;
            channels.insert(uuid, switch_tx);
        }

        // 7. Relay packets bidirectionally
        let (backend_reader, backend_writer, backend_state) = backend.into_split();
        let (client_read_state, client_write_state) = state.split();
        let (backend_read_state, backend_write_state) = backend_state.split();

        let relay_config = RelayConfig {
            keepalive_interval: Duration::from_secs(self.config.keepalive_interval_secs),
            keepalive_timeout: Duration::from_secs(self.config.keepalive_timeout_secs),
            plugins: Arc::clone(&self.plugins),
            forwarding_secret: Arc::clone(&self.forwarding_secret),
            compression_threshold: self.config.compression_threshold,
            compression_level: self.config.compression_level,
            player_name: name.clone(),
            player_uuid: uuid,
            player_protocol: protocol,
            current_server: backend_entry.name.clone(),
        };

        let relay_result = session::relay(
            reader,
            writer,
            client_read_state,
            client_write_state,
            backend_reader,
            backend_writer,
            backend_read_state,
            backend_write_state,
            relay_config,
            switch_rx,
        )
        .await;

        // 8. Cleanup
        {
            let mut channels = self.switch_channels.lock().await;
            channels.remove(&uuid);
        }
        self.online_players.fetch_sub(1, Ordering::Relaxed);
        self.plugins.fire_player_leave(&PlayerLeaveEvent {
            name: name.clone(),
            uuid,
            server: backend_entry.name.clone(),
        });
        tracing::info!("{} disconnected", name);
        relay_result
    }

    /// Online-mode authentication: X25519 key exchange + Mojang session verification.
    async fn authenticate_online(
        &self,
        reader: &mut tokio::net::tcp::OwnedReadHalf,
        writer: &mut tokio::net::tcp::OwnedWriteHalf,
        state: &mut ConnState,
        protocol: i32,
        name: &str,
        peer_addr: std::net::SocketAddr,
    ) -> Result<(u128, Vec<Property>, Option<crypto::SessionKeys>)> {
        let (keys, _exchange, _client_key_der, _server_key_der, _salt) =
            login::key_exchange_26_4(reader, writer, state, protocol, name).await?;

        let server_hash = keys.authentication_digest();
        let profile = verify_with_mojang(name, &server_hash).await?;

        login::apply_encryption(reader, writer, state, &keys).await?;

        let uuid = wire::uuid_from_string(&profile.id)
            .ok_or_else(|| ConnError::Malformed("invalid UUID from session server"))?;

        let properties: Vec<Property> = profile
            .properties
            .into_iter()
            .map(|p| Property {
                name: p.name,
                value: p.value,
                signature: p.signature,
            })
            .collect();

        tracing::info!(
            "authenticated {} as {} ({}) from {}",
            name,
            profile.name,
            wire::uuid_to_string(uuid),
            peer_addr
        );

        Ok((uuid, properties, Some(keys)))
    }
}

// ---------------------------------------------------------------------------
// Mojang session server verification
// ---------------------------------------------------------------------------

#[derive(Debug, serde::Deserialize)]
struct MojangProfile {
    id: String,
    name: String,
    #[serde(default)]
    properties: Vec<MojangProperty>,
}

#[derive(Debug, serde::Deserialize)]
struct MojangProperty {
    name: String,
    value: String,
    signature: Option<String>,
}

async fn verify_with_mojang(name: &str, server_hash: &str) -> Result<MojangProfile> {
    let url = format!(
        "https://sessionserver.mojang.com/session/minecraft/hasJoined?username={}&serverId={}",
        urlencoding(name),
        server_hash
    );

    let client = reqwest::Client::new();
    let response = client
        .get(&url)
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .map_err(|e| {
            tracing::error!("session server request failed: {}", e);
            ConnError::Malformed("session server unreachable")
        })?;

    if response.status() == reqwest::StatusCode::NO_CONTENT {
        return Err(ConnError::Malformed("session server: player did not join"));
    }
    if !response.status().is_success() {
        return Err(ConnError::Malformed("session server returned error"));
    }

    response
        .json::<MojangProfile>()
        .await
        .map_err(|_| ConnError::Malformed("invalid session server response"))
}

fn urlencoding(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{:02X}", b),
        })
        .collect()
}
