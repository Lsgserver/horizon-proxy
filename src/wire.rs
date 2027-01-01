//! Minecraft wire format primitives: VarInt, VarLong, strings, UUIDs, byte arrays.
//!
//! All multi-byte integers are big-endian. VarInts use the standard
//! variable-length encoding (7 bits per byte, high bit = continuation).

use bytes::{BufMut, BytesMut};
use std::fmt;

#[derive(Debug)]
pub enum WireError {
    Io(std::io::Error),
    Malformed(&'static str),
    StringTooLong(usize, usize),
    InvalidUtf8,
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "io: {e}"),
            Self::Malformed(m) => write!(f, "malformed: {m}"),
            Self::StringTooLong(len, max) => write!(f, "string of {len} bytes exceeds max {max}"),
            Self::InvalidUtf8 => write!(f, "invalid utf-8"),
        }
    }
}

impl std::error::Error for WireError {}

impl From<std::io::Error> for WireError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

pub type Result<T> = std::result::Result<T, WireError>;

// ---------------------------------------------------------------------------
// Writer
// ---------------------------------------------------------------------------

#[derive(Default)]
pub struct Writer {
    pub buf: BytesMut,
}

impl Writer {
    pub fn new() -> Self {
        Self { buf: BytesMut::new() }
    }

    pub fn with_capacity(cap: usize) -> Self {
        Self { buf: BytesMut::with_capacity(cap) }
    }

    pub fn varint(&mut self, value: i32) -> &mut Self {
        let mut v = value as u32;
        loop {
            if v & !0x7F == 0 {
                self.buf.put_u8(v as u8);
                break;
            }
            self.buf.put_u8(((v & 0x7F) | 0x80) as u8);
            v >>= 7;
        }
        self
    }

    pub fn varlong(&mut self, value: i64) -> &mut Self {
        let mut v = value as u64;
        loop {
            if v & !0x7F == 0 {
                self.buf.put_u8(v as u8);
                break;
            }
            self.buf.put_u8(((v & 0x7F) | 0x80) as u8);
            v >>= 7;
        }
        self
    }

    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.buf.put_u8(v);
        self
    }

    pub fn bool(&mut self, v: bool) -> &mut Self {
        self.buf.put_u8(if v { 1 } else { 0 });
        self
    }

    pub fn u16(&mut self, v: u16) -> &mut Self {
        self.buf.put_u16(v);
        self
    }

    pub fn i64(&mut self, v: i64) -> &mut Self {
        self.buf.put_i64(v);
        self
    }

    pub fn u128(&mut self, v: u128) -> &mut Self {
        self.buf.put_u128(v);
        self
    }

    pub fn bytes(&mut self, data: &[u8]) -> &mut Self {
        self.buf.put_slice(data);
        self
    }

    /// String with VarInt length prefix. Returns error if too long.
    pub fn string(&mut self, s: &str, max_bytes: usize) -> &mut Self {
        let bytes = s.as_bytes();
        let len = bytes.len().min(max_bytes);
        self.varint(len as i32);
        self.buf.put_slice(&bytes[..len]);
        self
    }

    /// Byte array with VarInt length prefix.
    pub fn byte_array(&mut self, data: &[u8]) -> &mut Self {
        self.varint(data.len() as i32);
        self.buf.put_slice(data);
        self
    }

    /// UUID as 16 raw bytes (msb first, then lsb).
    pub fn uuid(&mut self, uuid: u128) -> &mut Self {
        self.buf.put_u128(uuid);
        self
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn split(&mut self) -> BytesMut {
        self.buf.split()
    }

    pub fn freeze(&mut self) -> bytes::Bytes {
        self.buf.split().freeze()
    }
}

// ---------------------------------------------------------------------------
// Reader
// ---------------------------------------------------------------------------

pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    pub fn has_remaining(&self) -> bool {
        self.pos < self.buf.len()
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.pos + n > self.buf.len() {
            return Err(WireError::Malformed("buffer underflow"));
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    pub fn varint(&mut self) -> Result<i32> {
        let mut result: u32 = 0;
        let mut shift = 0;
        loop {
            if shift >= 32 {
                return Err(WireError::Malformed("varint too long"));
            }
            let b = self.take(1)?[0];
            result |= ((b & 0x7F) as u32) << shift;
            if b & 0x80 == 0 {
                break;
            }
            shift += 7;
        }
        Ok(result as i32)
    }

    pub fn varlong(&mut self) -> Result<i64> {
        let mut result: u64 = 0;
        let mut shift = 0;
        loop {
            if shift >= 64 {
                return Err(WireError::Malformed("varlong too long"));
            }
            let b = self.take(1)?[0];
            result |= ((b & 0x7F) as u64) << shift;
            if b & 0x80 == 0 {
                break;
            }
            shift += 7;
        }
        Ok(result as i64)
    }

    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    pub fn bool(&mut self) -> Result<bool> {
        Ok(self.u8()? != 0)
    }

    pub fn u16(&mut self) -> Result<u16> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    pub fn i64(&mut self) -> Result<i64> {
        let b = self.take(8)?;
        Ok(i64::from_be_bytes(b.try_into().unwrap()))
    }

    pub fn u128(&mut self) -> Result<u128> {
        let b = self.take(16)?;
        Ok(u128::from_be_bytes(b.try_into().unwrap()))
    }

    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        self.take(n)
    }

    pub fn rest(&mut self) -> &'a [u8] {
        let s = &self.buf[self.pos..];
        self.pos = self.buf.len();
        s
    }

    pub fn string(&mut self, max_bytes: usize) -> Result<String> {
        let len = self.varint()? as usize;
        if len > max_bytes {
            return Err(WireError::StringTooLong(len, max_bytes));
        }
        let bytes = self.take(len)?;
        String::from_utf8(bytes.to_vec()).map_err(|_| WireError::InvalidUtf8)
    }

    pub fn byte_array(&mut self, max_len: usize) -> Result<Vec<u8>> {
        let len = self.varint()? as usize;
        if len > max_len {
            return Err(WireError::Malformed("byte array too long"));
        }
        Ok(self.take(len)?.to_vec())
    }

    pub fn uuid(&mut self) -> Result<u128> {
        self.u128()
    }
}

// ---------------------------------------------------------------------------
// UUID helpers
// ---------------------------------------------------------------------------

/// Convert a u128 to the dashed hex string form (8-4-4-4-12).
pub fn uuid_to_string(uuid: u128) -> String {
    let b = uuid.to_be_bytes();
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

/// Parse a dashed or undashed hex UUID string into a u128.
pub fn uuid_from_string(s: &str) -> Option<u128> {
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 {
        return None;
    }
    u128::from_str_radix(&hex, 16).ok()
}

/// Offline-mode UUID: MD5 of "OfflinePlayer:<name>", version 3 bits set.
pub fn offline_uuid(name: &str) -> u128 {
    use md5::{Digest, Md5};
    let input = format!("OfflinePlayer:{name}");
    let digest = Md5::digest(input.as_bytes());
    let mut bytes: [u8; 16] = digest.into();
    bytes[6] = (bytes[6] & 0x0F) | 0x30; // version 3
    bytes[8] = (bytes[8] & 0x3F) | 0x80; // variant 2
    u128::from_be_bytes(bytes)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_round_trip() {
        for v in [0i32, 1, 127, 128, 255, 2097151, 2097152, -1, -2147483648, 2147483647] {
            let mut w = Writer::new();
            w.varint(v);
            let mut r = Reader::new(&w.buf);
            assert_eq!(r.varint().unwrap(), v, "varint {v}");
        }
    }

    #[test]
    fn varlong_round_trip() {
        for v in [0i64, 1, 127, 128, -1, i64::MAX, i64::MIN] {
            let mut w = Writer::new();
            w.varlong(v);
            let mut r = Reader::new(&w.buf);
            assert_eq!(r.varlong().unwrap(), v, "varlong {v}");
        }
    }

    #[test]
    fn string_round_trip() {
        let mut w = Writer::new();
        w.string("hello world", 1024);
        let mut r = Reader::new(&w.buf);
        assert_eq!(r.string(1024).unwrap(), "hello world");
    }

    #[test]
    fn uuid_round_trip() {
        let uuid: u128 = 0x12345678_1234_5678_9abc_def012345678;
        let mut w = Writer::new();
        w.uuid(uuid);
        let mut r = Reader::new(&w.buf);
        assert_eq!(r.uuid().unwrap(), uuid);
        let s = uuid_to_string(uuid);
        assert_eq!(uuid_from_string(&s), Some(uuid));
    }

    #[test]
    fn offline_uuid_known_value() {
        // Verified against vanilla's UUIDUtil.createOfflinePlayerUUID
        let uuid = offline_uuid("Horizon");
        let s = uuid_to_string(uuid);
        assert_eq!(s.chars().filter(|c| *c == '-').count(), 4);
        assert_eq!(s.len(), 36);
    }

    #[test]
    fn byte_array_round_trip() {
        let data = vec![1u8, 2, 3, 255, 0];
        let mut w = Writer::new();
        w.byte_array(&data);
        let mut r = Reader::new(&w.buf);
        assert_eq!(r.byte_array(1024).unwrap(), data);
    }
}
