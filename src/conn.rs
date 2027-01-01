//! Async connection framing: VarInt-length-prefixed packets, optional zlib
//! compression, optional AES/CFB8 encryption — the vanilla pipeline.
//!
//! State is split into `ReadState` and `WriteState` so that a connection's
//! read and write halves can be owned by separate tasks.

use crate::crypto::Cfb8;
use crate::wire::{Reader, WireError, Writer};
use bytes::BytesMut;
use flate2::read::{ZlibDecoder, ZlibEncoder};
use flate2::Compression;
use std::io::Read;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};

#[derive(Debug)]
pub enum ConnError {
    Io(std::io::Error),
    Wire(WireError),
    Malformed(&'static str),
    PacketTooLarge(usize),
}

impl std::fmt::Display for ConnError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "io: {e}"),
            Self::Wire(e) => write!(f, "wire: {e}"),
            Self::Malformed(m) => write!(f, "malformed: {m}"),
            Self::PacketTooLarge(n) => write!(f, "packet too large: {n} bytes"),
        }
    }
}

impl std::error::Error for ConnError {}

impl From<std::io::Error> for ConnError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<WireError> for ConnError {
    fn from(e: WireError) -> Self {
        Self::Wire(e)
    }
}

pub type Result<T> = std::result::Result<T, ConnError>;

const MAX_PACKET_SIZE: usize = 8 * 1024 * 1024; // 8 MiB
const MAX_UNCOMPRESSED_SIZE: usize = 8 * 1024 * 1024;

/// A decoded packet: its ID and payload (everything after the ID).
#[derive(Debug, Clone)]
pub struct Packet {
    pub id: i32,
    pub payload: BytesMut,
}

impl Packet {
    pub fn new(id: i32, payload: BytesMut) -> Self {
        Self { id, payload }
    }

    pub fn reader(&self) -> Reader<'_> {
        Reader::new(&self.payload)
    }
}

// ---------------------------------------------------------------------------
// Split connection state
// ---------------------------------------------------------------------------

/// Read-side connection state: decompression + decryption.
pub struct ReadState {
    compression_threshold: Option<i32>,
    decrypt: Option<Cfb8>,
}

/// Write-side connection state: compression + encryption.
pub struct WriteState {
    compression_threshold: Option<i32>,
    compression_level: Compression,
    encrypt: Option<Cfb8>,
}

/// A paired set of read/write states for one connection.
pub struct ConnState {
    pub read: ReadState,
    pub write: WriteState,
}

impl ConnState {
    pub fn new(compression_threshold: i32, compression_level: i32) -> Self {
        let level = if compression_level >= 0 && compression_level <= 9 {
            Compression::new(compression_level as u32)
        } else {
            Compression::default()
        };
        let threshold = if compression_threshold >= 0 {
            Some(compression_threshold)
        } else {
            None
        };
        Self {
            read: ReadState {
                compression_threshold: threshold,
                decrypt: None,
            },
            write: WriteState {
                compression_threshold: threshold,
                compression_level: level,
                encrypt: None,
            },
        }
    }

    pub fn set_compression(&mut self, threshold: i32) {
        let t = if threshold >= 0 { Some(threshold) } else { None };
        self.read.compression_threshold = t;
        self.write.compression_threshold = t;
    }

    pub fn compression_threshold(&self) -> Option<i32> {
        self.read.compression_threshold
    }

    /// Enable encryption with distinct inbound/outbound ciphers.
    pub fn enable_encryption(&mut self, inbound: Cfb8, outbound: Cfb8) {
        self.read.decrypt = Some(inbound);
        self.write.encrypt = Some(outbound);
    }

    pub fn is_encrypted(&self) -> bool {
        self.read.decrypt.is_some()
    }

    /// Split into independent read and write halves for separate tasks.
    pub fn split(self) -> (ReadState, WriteState) {
        (self.read, self.write)
    }
}

// ---------------------------------------------------------------------------
// Read
// ---------------------------------------------------------------------------

pub async fn read_packet(reader: &mut OwnedReadHalf, state: &mut ReadState) -> Result<Packet> {
    let frame_len = read_varint_from_stream(reader, state).await? as usize;
    if frame_len > MAX_PACKET_SIZE {
        return Err(ConnError::PacketTooLarge(frame_len));
    }
    if frame_len == 0 {
        return Err(ConnError::Malformed("empty frame"));
    }

    let mut frame = vec![0u8; frame_len];
    read_exact_decrypt(reader, state, &mut frame).await?;

    let mut buf = BytesMut::from(&frame[..]);

    // Decompression
    if let Some(threshold) = state.compression_threshold {
        let mut r = Reader::new(&buf);
        let data_len = r.varint()? as usize;
        let rest = r.rest();
        if data_len == 0 {
            buf = BytesMut::from(rest);
        } else {
            if data_len > MAX_UNCOMPRESSED_SIZE {
                return Err(ConnError::PacketTooLarge(data_len));
            }
            if rest.len() < threshold as usize {
                return Err(ConnError::Malformed("compressed packet below threshold"));
            }
            let mut decoder = ZlibDecoder::new(rest);
            let mut decompressed = Vec::with_capacity(data_len);
            decoder.read_to_end(&mut decompressed)?;
            if decompressed.len() != data_len {
                return Err(ConnError::Malformed("decompressed size mismatch"));
            }
            buf = BytesMut::from(&decompressed[..]);
        }
    }

    let mut r = Reader::new(&buf);
    let id = r.varint()?;
    let payload = BytesMut::from(r.rest());
    Ok(Packet { id, payload })
}

async fn read_varint_from_stream(reader: &mut OwnedReadHalf, state: &mut ReadState) -> Result<i32> {
    let mut result: u32 = 0;
    let mut shift = 0;
    loop {
        if shift >= 32 {
            return Err(ConnError::Malformed("varint too long"));
        }
        let mut byte = [0u8; 1];
        read_exact_decrypt(reader, state, &mut byte).await?;
        let b = byte[0];
        result |= ((b & 0x7F) as u32) << shift;
        if b & 0x80 == 0 {
            break;
        }
        shift += 7;
    }
    Ok(result as i32)
}

async fn read_exact_decrypt(
    reader: &mut OwnedReadHalf,
    state: &mut ReadState,
    buf: &mut [u8],
) -> Result<()> {
    reader.read_exact(buf).await?;
    if let Some(enc) = state.decrypt.as_mut() {
        enc.decrypt(buf);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Write
// ---------------------------------------------------------------------------

pub async fn write_packet(
    writer: &mut OwnedWriteHalf,
    state: &mut WriteState,
    id: i32,
    payload: &[u8],
) -> Result<()> {
    let mut inner = Writer::new();
    inner.varint(id);
    inner.bytes(payload);
    let inner_data = inner.freeze();

    let out_data: BytesMut = if let Some(threshold) = state.compression_threshold {
        if inner_data.len() >= threshold as usize {
            let mut encoder = ZlibEncoder::new(&inner_data[..], state.compression_level);
            let mut compressed = Vec::new();
            encoder.read_to_end(&mut compressed)?;
            let mut w = Writer::new();
            w.varint(inner_data.len() as i32);
            w.bytes(&compressed);
            w.split()
        } else {
            let mut w = Writer::new();
            w.varint(0);
            w.bytes(&inner_data);
            w.split()
        }
    } else {
        BytesMut::from(&inner_data[..])
    };

    let mut frame = Writer::new();
    frame.varint(out_data.len() as i32);
    frame.bytes(&out_data);
    let frame_data = frame.freeze();

    if let Some(enc) = state.encrypt.as_mut() {
        let mut buf = frame_data.to_vec();
        enc.encrypt(&mut buf);
        writer.write_all(&buf).await?;
    } else {
        writer.write_all(&frame_data).await?;
    }
    writer.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conn_state_compression_toggle() {
        let mut state = ConnState::new(256, -1);
        assert_eq!(state.compression_threshold(), Some(256));
        state.set_compression(-1);
        assert_eq!(state.compression_threshold(), None);
        state.set_compression(128);
        assert_eq!(state.compression_threshold(), Some(128));
    }

    #[test]
    fn conn_state_split() {
        let state = ConnState::new(256, -1);
        let (read, write) = state.split();
        assert_eq!(read.compression_threshold, Some(256));
        assert_eq!(write.compression_threshold, Some(256));
    }
}
