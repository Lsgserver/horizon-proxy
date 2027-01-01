//! Packet IDs per connection state and direction for protocol 779 (26.4.1).
//!
//! Source: horizon-rust/horizon `crates/horizon-protocol/src/ids.rs`,
//! generated from the vanilla data generator's packets report.

/// Protocol version for Minecraft 26.4.1.
pub const PROTOCOL_26_4_1: i32 = 779;
/// Protocol version for Minecraft 26.3.
pub const PROTOCOL_26_3: i32 = 777;

pub const SUPPORTED_PROTOCOLS: &[i32] = &[PROTOCOL_26_4_1, PROTOCOL_26_3];
pub const LATEST_PROTOCOL: i32 = PROTOCOL_26_4_1;
pub const LATEST_VERSION_NAME: &str = "26.4.1";

pub fn is_supported(protocol: i32) -> bool {
    SUPPORTED_PROTOCOLS.contains(&protocol)
}

pub mod handshake {
    pub mod serverbound {
        pub const INTENTION: i32 = 0;
    }
}

pub mod status {
    pub mod clientbound {
        pub const STATUS_RESPONSE: i32 = 0;
        pub const PONG_RESPONSE: i32 = 1;
    }
    pub mod serverbound {
        pub const STATUS_REQUEST: i32 = 0;
        pub const PING_REQUEST: i32 = 1;
    }
}

pub mod login {
    pub mod clientbound {
        pub const LOGIN_DISCONNECT: i32 = 0;
        pub const KEY: i32 = 1;
        pub const LOGIN_FINISHED: i32 = 2;
        pub const SETUP_COMPRESSION: i32 = 3;
        pub const CUSTOM_QUERY: i32 = 4;
        pub const COOKIE_REQUEST: i32 = 5;
        pub const APPLY_OPTIONS: i32 = 6;
    }
    pub mod serverbound {
        pub const HELLO: i32 = 0;
        pub const KEY: i32 = 1;
        pub const CUSTOM_QUERY_ANSWER: i32 = 2;
        pub const LOGIN_ACKNOWLEDGED: i32 = 3;
        pub const COOKIE_RESPONSE: i32 = 4;
        pub const OPTIONS_APPLIED: i32 = 5;
    }
}

pub mod configuration {
    pub mod clientbound {
        pub const COOKIE_REQUEST: i32 = 0;
        pub const CUSTOM_PAYLOAD: i32 = 1;
        pub const DISCONNECT: i32 = 2;
        pub const FINISH_CONFIGURATION: i32 = 3;
        pub const KEEP_ALIVE: i32 = 4;
        pub const PING: i32 = 5;
        pub const RESET_CHAT: i32 = 6;
        pub const REGISTRY_DATA: i32 = 7;
        pub const RESOURCE_PACK_POP: i32 = 8;
        pub const RESOURCE_PACK_PUSH: i32 = 9;
        pub const STORE_COOKIE: i32 = 11;
        pub const TRANSFER: i32 = 12;
        pub const UPDATE_ENABLED_FEATURES: i32 = 13;
        pub const UPDATE_TAGS: i32 = 14;
        pub const SELECT_KNOWN_PACKS: i32 = 15;
        pub const COMMANDS: i32 = 21;
    }
    pub mod serverbound {
        pub const CLIENT_INFORMATION: i32 = 0;
        pub const COOKIE_RESPONSE: i32 = 1;
        pub const CUSTOM_PAYLOAD: i32 = 2;
        pub const FINISH_CONFIGURATION: i32 = 3;
        pub const KEEP_ALIVE: i32 = 4;
        pub const PONG: i32 = 5;
        pub const SELECT_KNOWN_PACKS: i32 = 6;
        pub const CUSTOM_CLICK_ACTION: i32 = 7;
    }
}

pub mod play {
    pub mod clientbound {
        pub const BUNDLE_DELIMITER: i32 = 0;
        pub const COMMAND_SUGGESTIONS: i32 = 16;
        pub const COMMANDS: i32 = 17;
        pub const CUSTOM_PAYLOAD: i32 = 25;
        pub const DISCONNECT: i32 = 33;
        pub const DISGUISED_CHAT: i32 = 34;
        pub const KEEP_ALIVE: i32 = 46;
        pub const LOGIN: i32 = 51;
        pub const PING: i32 = 63;
        pub const PONG_RESPONSE: i32 = 64;
        pub const PLAYER_CHAT: i32 = 67;
        pub const PLAYER_INFO_UPDATE: i32 = 72;
        pub const PLAYER_POSITION: i32 = 74;
        pub const RESPAWN: i32 = 85;
        pub const SYSTEM_CHAT: i32 = 125;
    }
    pub mod serverbound {
        pub const ACCEPT_TELEPORTATION: i32 = 0;
        pub const CHAT_ACK: i32 = 6;
        pub const CHAT_COMMAND: i32 = 7;
        pub const CHAT_COMMAND_SIGNED: i32 = 8;
        pub const CHAT: i32 = 9;
        pub const CHAT_SESSION_UPDATE: i32 = 10;
        pub const CLIENT_COMMAND: i32 = 12;
        pub const CLIENT_INFORMATION: i32 = 14;
        pub const COMMAND_SUGGESTION: i32 = 15;
        pub const CUSTOM_PAYLOAD: i32 = 22;
        pub const KEEP_ALIVE: i32 = 28;
        pub const MOVE_PLAYER_POS: i32 = 30;
        pub const MOVE_PLAYER_POS_ROT: i32 = 31;
        pub const MOVE_PLAYER_ROT: i32 = 32;
        pub const MOVE_PLAYER_STATUS_ONLY: i32 = 33;
        pub const PLAYER_COMMAND: i32 = 42;
        pub const PLAYER_INPUT: i32 = 43;
        pub const PONG: i32 = 45;
        pub const TELEPORT_TO_ENTITY: i32 = 64;
    }
}

/// Handshake intent values.
pub mod intent {
    pub const STATUS: i32 = 1;
    pub const LOGIN: i32 = 2;
    pub const TRANSFER: i32 = 3;
}

/// Connection option flags (ClientboundLoginFinishedPacket / ApplyOptions).
pub mod options {
    pub const ENCRYPTION: u8 = 1;
    pub const COMPRESSION: u8 = 2;
}

/// The Velocity modern forwarding channel name.
pub const VELOCITY_PLAYER_INFO_CHANNEL: &str = "velocity:player_info";

/// Forwarding version horizon-server asks for and accepts.
pub const FORWARDING_VERSION: i32 = 1;
