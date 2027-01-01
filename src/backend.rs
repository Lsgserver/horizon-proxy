//! Backend connection: the proxy connects to a horizon-server backend as a
//! client, performs the login handshake, answers the Velocity modern
//! forwarding request, and then relays packets.

use crate::conn::{read_packet, write_packet, ConnError, ConnState, Result};
use crate::forwarding::{ForwardedPlayerInfo, CHANNEL, parse_request_data};
use crate::proto;
use crate::wire::{Reader, Writer};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};

pub struct BackendConnection {
    pub reader: OwnedReadHalf,
    pub writer: OwnedWriteHalf,
    pub state: ConnState,
}

impl BackendConnection {
    /// Connect to a backend server and perform the login + forwarding handshake.
    pub async fn connect(
        address: &str,
        player_name: &str,
        player_uuid: u128,
        protocol: i32,
        player_info: &ForwardedPlayerInfo,
        secret: &[u8],
        _compression_threshold: i32,
        compression_level: i32,
    ) -> Result<Self> {
        let stream = TcpStream::connect(address).await?;
        stream.set_nodelay(true)?;
        let (mut reader, mut writer) = stream.into_split();
        let mut state = ConnState::new(-1, compression_level); // no compression until told

        // 1. Handshake (intent = LOGIN)
        {
            let mut w = Writer::new();
            w.varint(protocol);
            w.string(address, 1024);
            let port: u16 = address
                .rsplit_once(':')
                .and_then(|(_, p)| p.parse().ok())
                .unwrap_or(25565);
            w.u16(port);
            w.varint(proto::intent::LOGIN);
            write_packet(&mut writer, &mut state.write, proto::handshake::serverbound::INTENTION, &w.freeze()).await?;
        }

        // 2. Login Start (Hello): name + UUID
        {
            let mut w = Writer::new();
            w.string(player_name, 16);
            w.uuid(player_uuid);
            write_packet(&mut writer, &mut state.write, proto::login::serverbound::HELLO, &w.freeze()).await?;
        }

        // 3. Wait for the backend's login plugin request (CUSTOM_QUERY on velocity:player_info)
        let transaction_id: i32;
        loop {
            let packet = read_packet(&mut reader, &mut state.read).await?;
            match packet.id {
                id if id == proto::login::clientbound::CUSTOM_QUERY => {
                    let mut r = Reader::new(&packet.payload);
                    let tx_id = r.varint()?;
                    let channel = r.string(1024)?;
                    let data = r.rest();
                    if channel == CHANNEL {
                        let _requested_version = parse_request_data(data);
                        transaction_id = tx_id;
                        break;
                    } else {
                        // Respond to unknown channels with a null payload
                        let mut w = Writer::new();
                        w.varint(tx_id);
                        w.bool(false); // not successful
                        write_packet(&mut writer, &mut state.write, proto::login::serverbound::CUSTOM_QUERY_ANSWER, &w.freeze()).await?;
                    }
                }
                id if id == proto::login::clientbound::SETUP_COMPRESSION => {
                    let mut r = Reader::new(&packet.payload);
                    let threshold = r.varint()?;
                    state.set_compression(threshold);
                }
                id if id == proto::login::clientbound::LOGIN_DISCONNECT => {
                    let mut r = Reader::new(&packet.payload);
                    let reason = r.string(262144).unwrap_or_default();
                    tracing::warn!("backend disconnected during login: {}", reason);
                    return Err(ConnError::Malformed("backend refused login"));
                }
                other => {
                    tracing::debug!("ignoring backend login packet id={}", other);
                }
            }
        }

        // 4. Answer the forwarding request with signed player info
        {
            let payload = player_info.encode_signed(secret);
            let mut w = Writer::new();
            w.varint(transaction_id);
            w.bool(true); // successful
            w.bytes(&payload);
            write_packet(&mut writer, &mut state.write, proto::login::serverbound::CUSTOM_QUERY_ANSWER, &w.freeze()).await?;
        }

        // 5. Wait for LoginFinished (or SetCompression then LoginFinished)
        loop {
            let packet = read_packet(&mut reader, &mut state.read).await?;
            match packet.id {
                id if id == proto::login::clientbound::SETUP_COMPRESSION => {
                    let mut r = Reader::new(&packet.payload);
                    let threshold = r.varint()?;
                    state.set_compression(threshold);
                }
                id if id == proto::login::clientbound::LOGIN_FINISHED => {
                    break;
                }
                id if id == proto::login::clientbound::LOGIN_DISCONNECT => {
                    let mut r = Reader::new(&packet.payload);
                    let reason = r.string(262144).unwrap_or_default();
                    tracing::warn!("backend disconnected after forwarding: {}", reason);
                    return Err(ConnError::Malformed("backend refused forwarded login"));
                }
                other => {
                    tracing::debug!("ignoring backend packet id={} during login finish", other);
                }
            }
        }

        // 6. Send LoginAcknowledged
        {
            write_packet(&mut writer, &mut state.write, proto::login::serverbound::LOGIN_ACKNOWLEDGED, &[]).await?;
        }

        Ok(Self { reader, writer, state })
    }

    /// Split into reader, writer, and state for bidirectional relay.
    pub fn into_split(self) -> (OwnedReadHalf, OwnedWriteHalf, ConnState) {
        (self.reader, self.writer, self.state)
    }
}
