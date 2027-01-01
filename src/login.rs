//! Client-facing login flow: handshake, login start, encryption (online mode),
//! and login success. Supports both online (Microsoft auth) and offline modes.

use crate::conn::{read_packet, write_packet, ConnError, ConnState, Result};
use crate::crypto::{
    self, KeyExchange, SessionInfo, SessionKeys, Side, Peer,
    OPTION_ENCRYPTION,
};
use crate::proto;
use crate::wire::{Reader, Writer};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};

/// Read the handshake packet. Returns (protocol, host, port, intent).
pub async fn read_handshake(
    reader: &mut OwnedReadHalf,
    state: &mut ConnState,
) -> Result<(i32, String, u16, i32)> {
    let packet = read_packet(reader, &mut state.read).await?;
    if packet.id != proto::handshake::serverbound::INTENTION {
        return Err(ConnError::Malformed("expected handshake intention"));
    }
    let mut r = Reader::new(&packet.payload);
    let protocol = r.varint()?;
    let host = r.string(32767)?; // proxies may see longer hosts
    let port = r.u16()?;
    let intent = r.varint()?;
    Ok((protocol, host, port, intent))
}

/// Read the login start (hello) packet. Returns (name, uuid).
pub async fn read_login_start(
    reader: &mut OwnedReadHalf,
    state: &mut ConnState,
) -> Result<(String, u128)> {
    let packet = read_packet(reader, &mut state.read).await?;
    if packet.id != proto::login::serverbound::HELLO {
        return Err(ConnError::Malformed("expected login hello"));
    }
    let mut r = Reader::new(&packet.payload);
    let name = r.string(16)?;
    let uuid = r.uuid()?;
    Ok((name, uuid))
}

/// Send a login disconnect with a JSON reason.
pub async fn send_disconnect(
    writer: &mut OwnedWriteHalf,
    state: &mut ConnState,
    reason: &str,
) -> Result<()> {
    let reason_json = serde_json::json!({ "text": reason }).to_string();
    let mut w = Writer::new();
    w.string(&reason_json, 262144);
    write_packet(writer, &mut state.write, proto::login::clientbound::LOGIN_DISCONNECT, &w.freeze()).await
}

/// Perform the X25519 key exchange with the client (26.4+ online mode).
/// Returns the session keys, the key exchange, client/server key DERs, and salt.
pub async fn key_exchange_26_4(
    reader: &mut OwnedReadHalf,
    writer: &mut OwnedWriteHalf,
    state: &mut ConnState,
    protocol: i32,
    player_name: &str,
) -> Result<(SessionKeys, KeyExchange, Vec<u8>, Vec<u8>, i64)> {
    let exchange = KeyExchange::generate();
    let server_der = exchange.public_key_der();

    let mut salt_bytes = [0u8; 8];
    crypto::random_bytes(&mut salt_bytes);
    let salt = i64::from_be_bytes(salt_bytes);

    // ClientboundKeyPacket (ID 1): salt, server_id, public_key, should_authenticate
    {
        let mut w = Writer::new();
        w.i64(salt);
        w.string("server", 20);
        w.byte_array(&server_der);
        w.bool(true); // should_authenticate
        write_packet(writer, &mut state.write, proto::login::clientbound::KEY, &w.freeze()).await?;
    }

    // ServerboundKeyPacket (ID 1): client_key, signature (32 bytes, no length prefix)
    let packet = read_packet(reader, &mut state.read).await?;
    if packet.id != proto::login::serverbound::KEY {
        return Err(ConnError::Malformed("expected client key packet"));
    }
    let mut r = Reader::new(&packet.payload);
    let client_key_der = r.byte_array(384)?;
    let signature = r.bytes(32)?.to_vec();

    let client_public = crypto::public_key_from_der(&client_key_der)
        .map_err(|_| ConnError::Malformed("malformed client X25519 key"))?;
    let shared = exchange
        .agree(&client_public)
        .map_err(|_| ConnError::Malformed("X25519 agreement failed"))?;

    let keys = SessionKeys::derive(
        &shared,
        SessionInfo {
            protocol,
            salt,
            authentication_requested: true,
        },
        Peer {
            name: "server",
            key_der: &server_der,
        },
        Peer {
            name: player_name,
            key_der: &client_key_der,
        },
    );

    if !keys.verify_integrity_digest(&signature) {
        return Err(ConnError::Malformed("integrity signature mismatch"));
    }

    Ok((keys, exchange, client_key_der, server_der.to_vec(), salt))
}

/// Send ApplyOptions(ENCRYPTION), wait for OptionsApplied, then enable encryption.
pub async fn apply_encryption(
    reader: &mut OwnedReadHalf,
    writer: &mut OwnedWriteHalf,
    state: &mut ConnState,
    keys: &SessionKeys,
) -> Result<()> {
    // ClientboundApplyOptionsPacket (ID 6): options byte
    {
        let mut w = Writer::new();
        w.u8(OPTION_ENCRYPTION);
        write_packet(writer, &mut state.write, proto::login::clientbound::APPLY_OPTIONS, &w.freeze()).await?;
    }

    // ServerboundOptionsAppliedPacket (ID 5): empty
    let packet = read_packet(reader, &mut state.read).await?;
    if packet.id != proto::login::serverbound::OPTIONS_APPLIED {
        return Err(ConnError::Malformed("expected options applied"));
    }

    // Enable encryption: server is Side::A
    let (inbound_key, outbound_key) = keys.stream_keys(Side::A);
    let (server_to_client_iv, client_to_server_iv) = keys.iv_pair();

    let inbound = crypto::Cfb8::new(&inbound_key, &client_to_server_iv);
    let outbound = crypto::Cfb8::new(&outbound_key, &server_to_client_iv);
    state.enable_encryption(inbound, outbound);

    Ok(())
}

/// Send SetCompression (login clientbound ID 3) and update local state.
pub async fn send_set_compression(
    writer: &mut OwnedWriteHalf,
    state: &mut ConnState,
    threshold: i32,
) -> Result<()> {
    let mut w = Writer::new();
    w.varint(threshold);
    write_packet(writer, &mut state.write, proto::login::clientbound::SETUP_COMPRESSION, &w.freeze()).await?;
    state.set_compression(threshold);
    Ok(())
}

/// Send LoginFinished (clientbound ID 2) with the game profile.
pub async fn send_login_finished(
    writer: &mut OwnedWriteHalf,
    state: &mut ConnState,
    uuid: u128,
    name: &str,
    properties: &[crate::forwarding::Property],
    options: u8,
) -> Result<()> {
    let mut w = Writer::new();
    // GameProfile: uuid, name, properties
    w.uuid(uuid);
    w.string(name, 16);
    w.varint(properties.len() as i32);
    for prop in properties {
        w.string(&prop.name, 64);
        w.string(&prop.value, 65536);
        match &prop.signature {
            Some(sig) => {
                w.bool(true);
                w.string(sig, 1024);
            }
            None => {
                w.bool(false);
            }
        }
    }
    // session: u128 (random)
    let mut session_bytes = [0u8; 16];
    crypto::random_bytes(&mut session_bytes);
    w.u128(u128::from_be_bytes(session_bytes));
    // options: u8
    w.u8(options);

    write_packet(writer, &mut state.write, proto::login::clientbound::LOGIN_FINISHED, &w.freeze()).await
}

/// Wait for LoginAcknowledged (serverbound ID 3).
pub async fn read_login_acknowledged(
    reader: &mut OwnedReadHalf,
    state: &mut ConnState,
) -> Result<()> {
    let packet = read_packet(reader, &mut state.read).await?;
    if packet.id != proto::login::serverbound::LOGIN_ACKNOWLEDGED {
        return Err(ConnError::Malformed("expected login acknowledged"));
    }
    Ok(())
}
