//! Velocity modern player information forwarding.
//!
//! The proxy connects to a backend like a client. After Login Start, the
//! backend sends a login plugin request (clientbound login packet 4,
//! `CUSTOM_QUERY`) on the channel `velocity:player_info` with one data byte:
//! the highest forwarding version it supports. The proxy answers with a login
//! plugin response (serverbound login packet 2, `CUSTOM_QUERY_ANSWER`) whose
//! payload is `signature` (32 bytes HMAC-SHA256) followed by `data`:
//!
//! ```text
//! data: version (VarInt), address (string), uuid (16 bytes), name (string),
//!       properties (VarInt count, each: name, value, has_signature bool,
//!       signature string when present)
//! ```
//!
//! horizon-server asks for version 1 and accepts only version 1.
//! See horizon-rust/horizon `docs/velocity-forwarding.md`.

use crate::crypto::hmac_sha256;
use crate::wire::{Reader, Writer};

pub const CHANNEL: &str = "velocity:player_info";
pub const FORWARDING_VERSION: i32 = 1;

/// A profile property (name, value, optional signature).
#[derive(Debug, Clone)]
pub struct Property {
    pub name: String,
    pub value: String,
    pub signature: Option<String>,
}

/// The player information the proxy forwards to a backend.
#[derive(Debug, Clone)]
pub struct ForwardedPlayerInfo {
    pub version: i32,
    /// The player's real IP address (string form).
    pub address: String,
    /// The player's UUID as 16 bytes.
    pub uuid: u128,
    pub name: String,
    pub properties: Vec<Property>,
}

impl ForwardedPlayerInfo {
    /// Serialize the `data` portion (everything after the signature).
    pub fn encode_data(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.varint(self.version);
        w.string(&self.address, 255);
        w.uuid(self.uuid);
        w.string(&self.name, 16);
        w.varint(self.properties.len() as i32);
        for prop in &self.properties {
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
        w.freeze().to_vec()
    }

    /// Build the full plugin response payload: HMAC-SHA256 signature + data.
    pub fn encode_signed(&self, secret: &[u8]) -> Vec<u8> {
        let data = self.encode_data();
        let signature = hmac_sha256(secret, &data);
        let mut out = Vec::with_capacity(32 + data.len());
        out.extend_from_slice(&signature);
        out.extend_from_slice(&data);
        out
    }
}

/// Parse the backend's forwarding request data (a single byte: the max version).
pub fn parse_request_data(data: &[u8]) -> i32 {
    if data.is_empty() {
        return FORWARDING_VERSION;
    }
    data[0] as i32
}

/// Decode a forwarded player info payload (signature already stripped).
/// Used in tests and by backends; the proxy only encodes.
pub fn decode_data(data: &[u8]) -> crate::wire::Result<ForwardedPlayerInfo> {
    let mut r = Reader::new(data);
    let version = r.varint()?;
    let address = r.string(255)?;
    let uuid = r.uuid()?;
    let name = r.string(16)?;
    let prop_count = r.varint()? as usize;
    let mut properties = Vec::with_capacity(prop_count.min(16));
    for _ in 0..prop_count {
        let prop_name = r.string(64)?;
        let value = r.string(65536)?;
        let has_sig = r.bool()?;
        let signature = if has_sig { Some(r.string(1024)?) } else { None };
        properties.push(Property {
            name: prop_name,
            value,
            signature,
        });
    }
    Ok(ForwardedPlayerInfo {
        version,
        address,
        uuid,
        name,
        properties,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_decode_round_trip() {
        let info = ForwardedPlayerInfo {
            version: 1,
            address: "203.0.113.42".into(),
            uuid: 0x12345678_1234_5678_9abc_def012345678,
            name: "Tester".into(),
            properties: vec![
                Property {
                    name: "textures".into(),
                    value: "e30=".into(),
                    signature: Some("sig".into()),
                },
                Property {
                    name: "hostname".into(),
                    value: "play.example.com".into(),
                    signature: None,
                },
            ],
        };
        let data = info.encode_data();
        let decoded = decode_data(&data).unwrap();
        assert_eq!(decoded.version, 1);
        assert_eq!(decoded.address, "203.0.113.42");
        assert_eq!(decoded.uuid, info.uuid);
        assert_eq!(decoded.name, "Tester");
        assert_eq!(decoded.properties.len(), 2);
        assert_eq!(decoded.properties[0].name, "textures");
        assert_eq!(decoded.properties[0].signature.as_deref(), Some("sig"));
        assert_eq!(decoded.properties[1].signature, None);
    }

    #[test]
    fn signed_payload_has_valid_hmac() {
        let secret = b"test-secret-key";
        let info = ForwardedPlayerInfo {
            version: 1,
            address: "127.0.0.1".into(),
            uuid: 1,
            name: "Alex".into(),
            properties: vec![],
        };
        let payload = info.encode_signed(secret);
        assert_eq!(payload.len(), 32 + info.encode_data().len());

        let (sig, data) = payload.split_at(32);
        let expected = hmac_sha256(secret, data);
        assert_eq!(sig, &expected[..]);
    }

    #[test]
    fn empty_properties_minimal_size() {
        // horizon docs: 67 bytes for name "Tester" and no properties (v1)
        let info = ForwardedPlayerInfo {
            version: 1,
            address: "127.0.0.1".into(),
            uuid: 0,
            name: "Tester".into(),
            properties: vec![],
        };
        let data = info.encode_data();
        // version(1) + addr_len(1)+9 + uuid(16) + name_len(1)+6 + prop_count(1) = 35
        // The docs say 67 bytes for the full payload (32 sig + 35 data = 67)
        assert_eq!(data.len() + 32, 67);
    }

    #[test]
    fn parse_request_versions() {
        assert_eq!(parse_request_data(&[1]), 1);
        assert_eq!(parse_request_data(&[4]), 4);
        assert_eq!(parse_request_data(&[]), FORWARDING_VERSION);
    }
}
