//! Status state: server list ping (MOTD, player count, version info).

use crate::conn::{read_packet, write_packet, ConnError, ConnState, Result};
use crate::proto;
use crate::wire::{Reader, Writer};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};

pub struct StatusInfo {
    pub motd: String,
    pub max_players: u32,
    pub online_players: u32,
    pub protocol: i32,
    pub version_name: String,
}

/// Handle a status connection: read the request, send the response, read the
/// ping, send the pong, then close.
pub async fn handle_status(
    reader: &mut OwnedReadHalf,
    writer: &mut OwnedWriteHalf,
    state: &mut ConnState,
    info: &StatusInfo,
) -> Result<()> {
    // Status Request (ID 0, empty payload)
    let packet = read_packet(reader, &mut state.read).await?;
    if packet.id != proto::status::serverbound::STATUS_REQUEST {
        return Err(ConnError::Malformed("expected status request"));
    }

    // Status Response (ID 0, JSON string)
    let json = build_status_json(info);
    let mut w = Writer::new();
    w.string(&json, 32767);
    write_packet(writer, &mut state.write, proto::status::clientbound::STATUS_RESPONSE, &w.freeze()).await?;

    // Ping Request (ID 1, i64 payload)
    let ping = read_packet(reader, &mut state.read).await?;
    if ping.id != proto::status::serverbound::PING_REQUEST {
        return Err(ConnError::Malformed("expected ping request"));
    }
    let mut r = Reader::new(&ping.payload);
    let time = r.i64()?;

    // Pong Response (ID 1, same i64)
    let mut w = Writer::new();
    w.i64(time);
    write_packet(writer, &mut state.write, proto::status::clientbound::PONG_RESPONSE, &w.freeze()).await?;

    Ok(())
}

fn build_status_json(info: &StatusInfo) -> String {
    serde_json::json!({
        "version": {
            "name": info.version_name,
            "protocol": info.protocol,
        },
        "players": {
            "max": info.max_players,
            "online": info.online_players,
            "sample": [],
        },
        "description": {
            "text": info.motd,
        },
    })
    .to_string()
}
