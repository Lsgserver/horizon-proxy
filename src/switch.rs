//! Server switching: move a player from one backend to another without
//! disconnecting the client.
//!
//! Uses the Velocity-style respawn approach:
//! 1. Send a RESPAWN packet to the client (different dimension forces a
//!    world reload, clearing client-side state from the old server)
//! 2. Close the old backend connection
//! 3. Connect to the new backend, perform login + Velocity modern forwarding
//! 4. The new backend sends configuration + play packets, relayed to the client
//!
//! For horizon-server backends with `[transfer]` enabled, a future version
//! could use the native hand-over protocol (player-expect/export/import/
//! confirm/release over the control endpoint) for a truly seamless switch
//! with no respawn flash. See horizon's docs/server.md.

use crate::backend::BackendConnection;
use crate::conn::{ConnError, Result};
use crate::forwarding::ForwardedPlayerInfo;
use crate::plugin::{PluginManager, ServerSwitchEvent, ServerSwitchedEvent};
use crate::proto;
use crate::wire::Writer;
use std::sync::Arc;
use tokio::net::tcp::OwnedWriteHalf;
use tokio::sync::mpsc;

/// A request to switch a player to a different backend server.
pub struct SwitchRequest {
    pub player_name: String,
    pub player_uuid: u128,
    pub target_server: String,
    pub target_address: String,
    pub player_info: ForwardedPlayerInfo,
    pub protocol: i32,
    /// Respond on this channel once the switch completes (or fails).
    pub response_tx: mpsc::Sender<std::result::Result<(), String>>,
}

/// The result of a server switch attempt.
pub enum SwitchOutcome {
    /// Switch succeeded; the relay should continue with the new backend.
    Success(BackendConnection, String),
    /// Switch failed; the relay should continue with the old backend.
    Failed(String),
}

/// Perform a server switch: send respawn to client, connect to new backend.
///
/// Returns the new backend connection on success. The caller is responsible
/// for dropping the old backend connection and resuming the relay.
pub async fn perform_switch(
    client_writer: &mut OwnedWriteHalf,
    client_write_state: &mut crate::conn::WriteState,
    current_server: &str,
    request: SwitchRequest,
    forwarding_secret: &[u8],
    compression_threshold: i32,
    compression_level: i32,
    plugins: &Arc<PluginManager>,
) -> SwitchOutcome {
    // 1. Fire plugin event — plugins can deny the switch
    let mut event = ServerSwitchEvent {
        name: request.player_name.clone(),
        uuid: request.player_uuid,
        from_server: current_server.to_owned(),
        to_server: request.target_server.clone(),
        deny_reason: None,
    };
    if let Some(reason) = plugins.fire_server_switch(&mut event) {
        tracing::info!(
            "server switch denied for {}: {}",
            request.player_name,
            reason
        );
        let _ = request.response_tx.send(Err(reason)).await;
        return SwitchOutcome::Failed("switch denied by plugin".into());
    }

    tracing::info!(
        "switching {} from {} to {}",
        request.player_name,
        current_server,
        request.target_server
    );

    // 2. Send RESPAWN to the client to clear old world state.
    //    The respawn packet (play clientbound ID 85) tells the client to
    //    load a different dimension, which resets chunks, entities, etc.
    if let Err(e) = send_respawn(client_writer, client_write_state).await {
        tracing::warn!("failed to send respawn during switch: {}", e);
        let _ = request
            .response_tx
            .send(Err(format!("failed to send respawn: {e}")))
            .await;
        return SwitchOutcome::Failed(format!("respawn failed: {e}"));
    }

    // 3. Connect to the new backend
    let backend = match BackendConnection::connect(
        &request.target_address,
        &request.player_name,
        request.player_uuid,
        request.protocol,
        &request.player_info,
        forwarding_secret,
        compression_threshold,
        compression_level,
    )
    .await
    {
        Ok(b) => b,
        Err(e) => {
            tracing::error!(
                "failed to connect to backend {} during switch: {}",
                request.target_server,
                e
            );
            let _ = request
                .response_tx
                .send(Err(format!("backend connection failed: {e}")))
                .await;
            return SwitchOutcome::Failed(format!("backend connect failed: {e}"));
        }
    };

    // 4. Fire the switched event
    plugins.fire_server_switched(&ServerSwitchedEvent {
        name: request.player_name.clone(),
        uuid: request.player_uuid,
        from_server: current_server.to_owned(),
        to_server: request.target_server.clone(),
    });

    let _ = request.response_tx.send(Ok(())).await;
    tracing::info!(
        "{} switched to {}",
        request.player_name,
        request.target_server
    );

    SwitchOutcome::Success(backend, request.target_server)
}

/// Send a RESPAWN packet to the client (play clientbound ID 85).
///
/// The respawn packet format for protocol 779:
/// - dimension_type: VarInt (registry ID)
/// - dimension_name: String (identifier)
/// - hashed_seed: i64
/// - game_mode: u8
/// - previous_game_mode: i8
/// - is_debug: bool
/// - is_flat: bool
/// - last_death_location: Optional (bool + optional data)
/// - portal_cooldown: VarInt
/// - sea_level: VarInt
/// - data_kept: u8 (bitmask: 1=keep attributes, 2=keep inventory, 4=keep all)
///
/// We send a minimal respawn with data_kept=0 (reset everything) to force
/// the client to fully reload from the new server.
async fn send_respawn(
    writer: &mut OwnedWriteHalf,
    state: &mut crate::conn::WriteState,
) -> Result<()> {
    let mut w = Writer::new();
    // dimension_type: VarInt — use 0 (overworld registry ID, backend will override)
    w.varint(0);
    // dimension_name: String
    w.string("minecraft:overworld", 1024);
    // hashed_seed: i64
    w.i64(0);
    // game_mode: u8 (0 = survival)
    w.u8(0);
    // previous_game_mode: i8 (-1 = none)
    w.u8(0xFF);
    // is_debug: bool
    w.bool(false);
    // is_flat: bool
    w.bool(false);
    // last_death_location: Optional — bool(false) = none
    w.bool(false);
    // portal_cooldown: VarInt
    w.varint(0);
    // sea_level: VarInt
    w.varint(63);
    // data_kept: u8 — 0 means keep nothing (full reset)
    w.u8(0);

    crate::conn::write_packet(writer, state, proto::play::clientbound::RESPAWN, &w.freeze()).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn respawn_packet_has_correct_id() {
        assert_eq!(proto::play::clientbound::RESPAWN, 85);
    }
}
