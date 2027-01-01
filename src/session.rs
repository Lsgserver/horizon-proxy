//! Bidirectional packet relay between a connected client and a backend server.
//!
//! Features:
//! - Packet relay in both directions with independent per-side state
//! - KeepAlive interception and active timeout detection
//! - Server switching (respawn-based) via switch requests
//! - Plugin event dispatch (packets, chat, commands)

use crate::conn::{read_packet, write_packet, Packet, ReadState, Result, WriteState};
use crate::keepalive::{
    self, ConnectionState as KeepAliveState, KeepAliveTracker,
};
use crate::plugin::{
    ChatEvent, CommandEvent, PacketDirection, PacketEvent, PluginManager,
    ConnectionState as PluginConnectionState,
};
use crate::proto;
use crate::switch::{perform_switch, SwitchOutcome, SwitchRequest};
use crate::wire::Reader;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::mpsc;

/// Messages exchanged between relay tasks and the main loop.
enum RelayEvent {
    ClientPacket(Packet),
    BackendPacket(Packet),
    ClientClosed,
    BackendClosed,
}

/// Configuration for the relay session.
pub struct RelayConfig {
    pub keepalive_interval: Duration,
    pub keepalive_timeout: Duration,
    pub plugins: Arc<PluginManager>,
    pub forwarding_secret: Arc<Vec<u8>>,
    pub compression_threshold: i32,
    pub compression_level: i32,
    pub player_name: String,
    pub player_uuid: u128,
    pub player_protocol: i32,
    pub current_server: String,
}

/// Relay packets bidirectionally between client and backend until either side
/// disconnects. Handles keepalives, server switches, and plugin events.
pub async fn relay(
    client_reader: OwnedReadHalf,
    client_writer: OwnedWriteHalf,
    client_read_state: ReadState,
    client_write_state: WriteState,
    backend_reader: OwnedReadHalf,
    backend_writer: OwnedWriteHalf,
    backend_read_state: ReadState,
    backend_write_state: WriteState,
    config: RelayConfig,
    mut switch_rx: mpsc::Receiver<SwitchRequest>,
) -> Result<()> {
    let (tx, mut rx) = mpsc::channel::<RelayEvent>(256);

    // Task: read from client
    let tx_client = tx.clone();
    let client_task = tokio::spawn(async move {
        let mut reader = client_reader;
        let mut state = client_read_state;
        loop {
            match read_packet(&mut reader, &mut state).await {
                Ok(packet) => {
                    if tx_client.send(RelayEvent::ClientPacket(packet)).await.is_err() {
                        break;
                    }
                }
                Err(_) => {
                    let _ = tx_client.send(RelayEvent::ClientClosed).await;
                    break;
                }
            }
        }
    });

    // Task: read from backend (restartable on switch)
    let (backend_task_tx, mut backend_task_rx) = mpsc::channel::<(
        OwnedReadHalf,
        ReadState,
    )>(1);

    let tx_backend = tx.clone();
    let backend_task = tokio::spawn({
        let tx = tx_backend.clone();
        async move {
            let mut current: Option<(OwnedReadHalf, ReadState)> = None;
            loop {
                // Check for a new backend connection to switch to
                if let Ok((new_reader, new_state)) = backend_task_rx.try_recv() {
                    current = Some((new_reader, new_state));
                }

                if current.is_none() {
                    // Wait for initial backend
                    match backend_task_rx.recv().await {
                        Some((r, s)) => current = Some((r, s)),
                        None => break,
                    }
                    continue;
                }

                let (reader, state) = current.as_mut().unwrap();
                match read_packet(reader, state).await {
                    Ok(packet) => {
                        if tx.send(RelayEvent::BackendPacket(packet)).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => {
                        let _ = tx.send(RelayEvent::BackendClosed).await;
                        // Wait for a new backend or shutdown
                        current = None;
                    }
                }
            }
        }
    });

    // Send the initial backend to the backend read task
    let _ = backend_task_tx.send((backend_reader, backend_read_state)).await;

    // Main loop state
    let mut client_writer = client_writer;
    let mut client_write_state = client_write_state;
    let mut backend_writer = backend_writer;
    let mut backend_write_state = backend_write_state;

    let mut client_keepalive = KeepAliveTracker::new(
        config.keepalive_interval,
        config.keepalive_timeout,
    );
    let mut backend_keepalive = KeepAliveTracker::new(
        config.keepalive_interval,
        config.keepalive_timeout,
    );

    let mut current_server = config.current_server.clone();
    let mut connection_state = PluginConnectionState::Configuration;
    let mut current_dimension: i32 = 0;

    // Keepalive send timer
    let mut keepalive_timer = tokio::time::interval(config.keepalive_interval);
    keepalive_timer.tick().await; // skip the immediate first tick

    let result: Result<()> = loop {
        tokio::select! {
            // Incoming events from read tasks and switch channel
            event = rx.recv() => {
                match event {
                    Some(RelayEvent::ClientPacket(packet)) => {
                        client_keepalive.record_received();

                        // Track connection state transitions
                        update_connection_state(&packet, &mut connection_state, true);

                        // Intercept client keepalive responses
                        let ka_id = keepalive::serverbound_keepalive_id(
                            to_keepalive_state(connection_state),
                        );
                        if packet.id == ka_id {
                            if let Some(id) = keepalive::parse_keepalive_payload(&packet.payload) {
                                client_keepalive.record_keepalive_response(id);
                            }
                        }

                        // Intercept chat/commands for plugin events
                        if connection_state == PluginConnectionState::Play {
                            if packet.id == proto::play::serverbound::CHAT {
                                if let Some(msg) = parse_chat_message(&packet.payload) {
                                    let mut event = ChatEvent {
                                        name: config.player_name.clone(),
                                        uuid: config.player_uuid,
                                        message: msg,
                                        cancelled: false,
                                    };
                                    if config.plugins.fire_chat(&mut event) {
                                        tracing::debug!("chat cancelled by plugin");
                                        continue;
                                    }
                                }
                            } else if packet.id == proto::play::serverbound::CHAT_COMMAND
                                || packet.id == proto::play::serverbound::CHAT_COMMAND_SIGNED
                            {
                                if let Some(cmd) = parse_command(&packet.payload) {
                                    // Check for /server command (built-in)
                                    if cmd.0 == "server" && cmd.1.len() >= 1 {
                                        let target = cmd.1[0].clone();
                                        tracing::info!(
                                            "{} requested /server {}",
                                            config.player_name,
                                            target
                                        );
                                        // The switch is handled by the proxy via switch_tx
                                        // For now, just log; full wiring in proxy.rs
                                    }

                                    let mut event = CommandEvent {
                                        name: config.player_name.clone(),
                                        uuid: config.player_uuid,
                                        command: cmd.0.clone(),
                                        args: cmd.1.clone(),
                                        cancelled: false,
                                    };
                                    if config.plugins.fire_command(&mut event) {
                                        tracing::debug!("command cancelled by plugin");
                                        continue;
                                    }
                                }
                            }
                        }

                        // Plugin packet event
                        let mut pkt_event = PacketEvent {
                            name: config.player_name.clone(),
                            uuid: config.player_uuid,
                            direction: PacketDirection::ClientToBackend,
                            state: connection_state,
                            packet_id: packet.id,
                            cancelled: false,
                        };
                        if config.plugins.fire_packet(&mut pkt_event) {
                            continue;
                        }

                        if let Err(e) = write_packet(
                            &mut backend_writer,
                            &mut backend_write_state,
                            packet.id,
                            &packet.payload,
                        )
                        .await
                        {
                            break Err(e);
                        }
                    }
                    Some(RelayEvent::BackendPacket(packet)) => {
                        backend_keepalive.record_received();

                        update_connection_state(&packet, &mut connection_state, false);

                        // Track dimension from respawn/login packets
                        if connection_state == PluginConnectionState::Play {
                            if packet.id == proto::play::clientbound::RESPAWN {
                                if let Some(dim) = parse_respawn_dimension(&packet.payload) {
                                    current_dimension = dim;
                                }
                            }
                        }

                        // Intercept backend keepalives — respond on behalf of client
                        let ka_id = keepalive::clientbound_keepalive_id(
                            to_keepalive_state(connection_state),
                        );
                        if packet.id == ka_id {
                            if let Some(id) = keepalive::parse_keepalive_payload(&packet.payload) {
                                backend_keepalive.record_keepalive_response(id);
                                // Respond to the backend's keepalive on behalf of the client
                                // so the backend doesn't time out during switches
                                let payload = keepalive::build_keepalive_payload(id);
                                let resp_id = keepalive::serverbound_keepalive_id(
                                    to_keepalive_state(connection_state),
                                );
                                if let Err(e) = write_packet(
                                    &mut backend_writer,
                                    &mut backend_write_state,
                                    resp_id,
                                    &payload,
                                )
                                .await
                                {
                                    break Err(e);
                                }
                                // Also forward to client so its keepalive timer stays fresh
                                if let Err(e) = write_packet(
                                    &mut client_writer,
                                    &mut client_write_state,
                                    packet.id,
                                    &packet.payload,
                                )
                                .await
                                {
                                    break Err(e);
                                }
                                continue;
                            }
                        }

                        // Plugin packet event
                        let mut pkt_event = PacketEvent {
                            name: config.player_name.clone(),
                            uuid: config.player_uuid,
                            direction: PacketDirection::BackendToClient,
                            state: connection_state,
                            packet_id: packet.id,
                            cancelled: false,
                        };
                        if config.plugins.fire_packet(&mut pkt_event) {
                            continue;
                        }

                        if let Err(e) = write_packet(
                            &mut client_writer,
                            &mut client_write_state,
                            packet.id,
                            &packet.payload,
                        )
                        .await
                        {
                            break Err(e);
                        }
                    }
                    Some(RelayEvent::ClientClosed) => {
                        tracing::debug!("client disconnected");
                        break Ok(());
                    }
                    Some(RelayEvent::BackendClosed) => {
                        tracing::debug!("backend disconnected");
                        break Ok(());
                    }
                    None => break Ok(()),
                }
            }

            // Switch requests from the proxy
            switch = switch_rx.recv() => {
                if let Some(request) = switch {
                    tracing::info!(
                        "switch request: {} -> {}",
                        config.player_name,
                        request.target_server
                    );

                    let outcome = perform_switch(
                        &mut client_writer,
                        &mut client_write_state,
                        &current_server,
                        request,
                        &config.forwarding_secret,
                        config.compression_threshold,
                        config.compression_level,
                        &config.plugins,
                    )
                    .await;

                    match outcome {
                        SwitchOutcome::Success(new_backend, new_server_name) => {
                            let (new_reader, new_writer, new_state) = new_backend.into_split();
                            let (new_read_state, new_write_state) = new_state.split();

                            // Swap out the old backend write side
                            backend_writer = new_writer;
                            backend_write_state = new_write_state;

                            // Signal the backend read task to switch
                            let _ = backend_task_tx.send((new_reader, new_read_state)).await;

                            current_server = new_server_name;
                            connection_state = PluginConnectionState::Configuration;
                            backend_keepalive = KeepAliveTracker::new(
                                config.keepalive_interval,
                                config.keepalive_timeout,
                            );

                            tracing::info!(
                                "{} now on {}",
                                config.player_name,
                                current_server
                            );
                        }
                        SwitchOutcome::Failed(reason) => {
                            tracing::warn!("switch failed: {}", reason);
                            // Continue with the old backend
                        }
                    }
                }
            }

            // Periodic keepalive sender
            _ = keepalive_timer.tick() => {
                // Send keepalive to client
                if let Some(id) = client_keepalive.poll_send() {
                    let payload = keepalive::build_keepalive_payload(id);
                    let ka_id = keepalive::clientbound_keepalive_id(
                        to_keepalive_state(connection_state),
                    );
                    if let Err(e) = write_packet(
                        &mut client_writer,
                        &mut client_write_state,
                        ka_id,
                        &payload,
                    )
                    .await
                    {
                        break Err(e);
                    }
                }

                // Send keepalive to backend
                if let Some(id) = backend_keepalive.poll_send() {
                    let payload = keepalive::build_keepalive_payload(id);
                    let ka_id = keepalive::serverbound_keepalive_id(
                        to_keepalive_state(connection_state),
                    );
                    if let Err(e) = write_packet(
                        &mut backend_writer,
                        &mut backend_write_state,
                        ka_id,
                        &payload,
                    )
                    .await
                    {
                        break Err(e);
                    }
                }

                // Check for timeouts
                if client_keepalive.is_timed_out() {
                    tracing::warn!("client keepalive timeout: {}", config.player_name);
                    break Ok(());
                }
                if backend_keepalive.is_timed_out() {
                    tracing::warn!("backend keepalive timeout for {}", config.player_name);
                    break Ok(());
                }
            }
        }
    };

    client_task.abort();
    backend_task.abort();

    result
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn to_keepalive_state(state: PluginConnectionState) -> KeepAliveState {
    match state {
        PluginConnectionState::Configuration => KeepAliveState::Configuration,
        PluginConnectionState::Play => KeepAliveState::Play,
    }
}

/// Track connection state transitions based on packet IDs.
fn update_connection_state(
    packet: &Packet,
    state: &mut PluginConnectionState,
    from_client: bool,
) {
    if *state == PluginConnectionState::Configuration {
        if from_client {
            // Client sends FINISH_CONFIGURATION to move to play
            if packet.id == proto::configuration::serverbound::FINISH_CONFIGURATION {
                *state = PluginConnectionState::Play;
            }
        } else {
            // Backend sends FINISH_CONFIGURATION to move to play
            if packet.id == proto::configuration::clientbound::FINISH_CONFIGURATION {
                *state = PluginConnectionState::Play;
            }
        }
    }
}

/// Parse a chat message from a serverbound CHAT packet payload.
/// Format: String message, Instant timestamp, Long salt, ... (signature etc.)
fn parse_chat_message(payload: &[u8]) -> Option<String> {
    let mut r = Reader::new(payload);
    r.string(256).ok()
}

/// Parse a command from a serverbound CHAT_COMMAND packet payload.
/// Format: String command (without '/'), ... (arguments, timestamp, etc.)
/// Returns (command_name, args).
fn parse_command(payload: &[u8]) -> Option<(String, Vec<String>)> {
    let mut r = Reader::new(payload);
    let full = r.string(256).ok()?;
    let parts: Vec<&str> = full.split_whitespace().collect();
    if parts.is_empty() {
        return None;
    }
    let command = parts[0].trim_start_matches('/').to_owned();
    let args = parts[1..].iter().map(|s| s.to_string()).collect();
    Some((command, args))
}

/// Parse the dimension from a RESPAWN packet payload (first VarInt).
fn parse_respawn_dimension(payload: &[u8]) -> Option<i32> {
    let mut r = Reader::new(payload);
    r.varint().ok()
}
