//! Cryptographic primitives for the Minecraft 26.4.1 (protocol 779) login:
//! X25519 key exchange, HKDF-SHA256 session key schedule, AES/CFB8 connection
//! encryption, HMAC-SHA256 (integrity + Velocity forwarding), and the Java
//! `LegacyRandom` used for IV derivation.
//!
//! Mirrors horizon-rust/horizon `crates/horizon-protocol/src/crypto/`.

use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit, generic_array::GenericArray};
use curve25519_dalek::montgomery::MontgomeryPoint;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use sha1::{Digest as Sha1Digest, Sha1};

pub const OPTION_ENCRYPTION: u8 = 1;
pub const OPTION_COMPRESSION: u8 = 2;

const SEPARATOR: u8 = 43; // '+'

/// `SessionKeyExchange.SALT`: three longs, big-endian, concatenated.
const EXCHANGE_SALT: [u8; 24] = [
    0x2c, 0x57, 0xd3, 0x11, 0xd9, 0xda, 0xf2, 0x87, 0x73, 0x38, 0x2f, 0x89, 0x2c, 0x0a, 0x48, 0xfc,
    0x5e, 0x4a, 0xc3, 0x55, 0x53, 0x3c, 0x9a, 0x90,
];

/// DER prefix of an X.509 SubjectPublicKeyInfo holding an X25519 key.
pub const X25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00,
];

// ---------------------------------------------------------------------------
// Random
// ---------------------------------------------------------------------------

pub fn random_bytes(out: &mut [u8]) {
    use rand::RngCore;
    rand::thread_rng().fill_bytes(out);
}

pub fn generate_secret() -> [u8; 16] {
    let mut key = [0u8; 16];
    random_bytes(&mut key);
    key
}

// ---------------------------------------------------------------------------
// AES/CFB8 stream cipher
// ---------------------------------------------------------------------------

/// AES/CFB8 stream state for one direction of a connection.
/// Minecraft uses the 16-byte key as both key and IV (legacy) or distinct
/// derived keys/IVs (26.4+).
#[derive(Clone)]
pub struct Cfb8 {
    aes: Aes128,
    register: [u8; 16],
}

impl Cfb8 {
    pub fn new(key: &[u8; 16], iv: &[u8; 16]) -> Self {
        Self {
            aes: Aes128::new(GenericArray::from_slice(key)),
            register: *iv,
        }
    }

    /// Encrypt in place. CFB8: each byte's keystream is AES(register), then
    /// the register shifts left by one and the ciphertext byte enters at the end.
    pub fn encrypt(&mut self, data: &mut [u8]) {
        for byte in data.iter_mut() {
            let mut block = GenericArray::clone_from_slice(&self.register);
            self.aes.encrypt_block(&mut block);
            *byte ^= block[0];
            self.register.copy_within(1.., 0);
            self.register[15] = *byte;
        }
    }

    /// Decrypt in place. Same keystream; the register fills with ciphertext.
    pub fn decrypt(&mut self, data: &mut [u8]) {
        for byte in data.iter_mut() {
            let mut block = GenericArray::clone_from_slice(&self.register);
            self.aes.encrypt_block(&mut block);
            let cipher = *byte;
            *byte ^= block[0];
            self.register.copy_within(1.., 0);
            self.register[15] = cipher;
        }
    }
}

// ---------------------------------------------------------------------------
// X25519 key exchange (26.4+ login)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    /// The server (side A in vanilla's SessionKeyExchange).
    A,
    /// The client (side B).
    B,
}

pub struct KeyExchange {
    secret: [u8; 32],
    public: [u8; 32],
}

impl KeyExchange {
    pub fn generate() -> Self {
        let mut secret = [0u8; 32];
        random_bytes(&mut secret);
        Self::from_secret(secret)
    }

    pub fn from_secret(secret: [u8; 32]) -> Self {
        let public = MontgomeryPoint::mul_base_clamped(secret).to_bytes();
        Self { secret, public }
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.public
    }

    /// X.509 SubjectPublicKeyInfo encoding (44 bytes: 12-byte prefix + 32-byte key).
    pub fn public_key_der(&self) -> [u8; 44] {
        let mut der = [0u8; 44];
        der[..12].copy_from_slice(&X25519_SPKI_PREFIX);
        der[12..].copy_from_slice(&self.public);
        der
    }

    pub fn agree(&self, peer_public: &[u8; 32]) -> Result<[u8; 32], &'static str> {
        let shared = MontgomeryPoint(*peer_public).mul_clamped(self.secret).to_bytes();
        if shared == [0u8; 32] {
            return Err("X25519 produced the all-zero secret");
        }
        Ok(shared)
    }
}

pub fn public_key_from_der(der: &[u8]) -> Result<[u8; 32], &'static str> {
    if der.len() != 44 || der[..12] != X25519_SPKI_PREFIX {
        return Err("malformed X25519 SubjectPublicKeyInfo");
    }
    Ok(der[12..].try_into().unwrap())
}

// ---------------------------------------------------------------------------
// Session key derivation (HKDF-SHA256)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
pub struct SessionInfo {
    pub protocol: i32,
    pub salt: i64,
    pub authentication_requested: bool,
}

pub struct Peer<'a> {
    pub name: &'a str,
    pub key_der: &'a [u8],
}

pub struct SessionKeys {
    stream_a_to_b: [u8; 16],
    stream_b_to_a: [u8; 16],
    auth_key: [u8; 32],
    integrity_key: [u8; 32],
    info: SessionInfo,
    a_name: String,
    a_key: Vec<u8>,
    b_name: String,
    b_key: Vec<u8>,
}

impl SessionKeys {
    pub fn derive(shared: &[u8; 32], info: SessionInfo, a: Peer<'_>, b: Peer<'_>) -> Self {
        let mut salt = [0u8; 32];
        salt[..8].copy_from_slice(&info.salt.to_be_bytes());
        salt[8..].copy_from_slice(&EXCHANGE_SALT);
        let hkdf = Hkdf::<Sha256>::new(Some(&salt), shared);
        let connection = format!("a={};b={};protocol={}", a.name, b.name, info.protocol);
        let auth = format!("a={};b={}", a.name, b.name);

        let mut stream_a_to_b = [0u8; 16];
        let mut stream_b_to_a = [0u8; 16];
        let mut auth_key = [0u8; 32];
        let mut integrity_key = [0u8; 32];

        hkdf.expand(format!("a_to_b;{connection}").as_bytes(), &mut stream_a_to_b)
            .expect("HKDF expand");
        hkdf.expand(format!("b_to_a;{connection}").as_bytes(), &mut stream_b_to_a)
            .expect("HKDF expand");
        hkdf.expand(format!("authenticate;{auth}").as_bytes(), &mut auth_key)
            .expect("HKDF expand");
        hkdf.expand(format!("verify;{auth}").as_bytes(), &mut integrity_key)
            .expect("HKDF expand");

        Self {
            stream_a_to_b,
            stream_b_to_a,
            auth_key,
            integrity_key,
            info,
            a_name: a.name.to_owned(),
            a_key: a.key_der.to_vec(),
            b_name: b.name.to_owned(),
            b_key: b.key_der.to_vec(),
        }
    }

    fn integrity_mac(&self) -> Hmac<Sha256> {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.integrity_key)
            .expect("HMAC accepts any key length");
        mac.update(&self.info.protocol.to_be_bytes());
        mac.update(&[SEPARATOR]);
        mac.update(&self.info.salt.to_be_bytes());
        mac.update(&[SEPARATOR]);
        mac.update(&[if self.info.authentication_requested { 1 } else { 2 }]);
        mac.update(&[SEPARATOR]);
        mac.update(self.a_name.as_bytes());
        mac.update(&[SEPARATOR]);
        mac.update(&self.a_key);
        mac.update(&[SEPARATOR]);
        mac.update(self.b_name.as_bytes());
        mac.update(&[SEPARATOR]);
        mac.update(&self.b_key);
        mac
    }

    pub fn integrity_digest(&self) -> [u8; 32] {
        self.integrity_mac().finalize().into_bytes().into()
    }

    pub fn verify_integrity_digest(&self, signature: &[u8]) -> bool {
        self.integrity_mac().verify_slice(signature).is_ok()
    }

    /// Base32-hex (Apache Commons Codec hex alphabet) of the lower 25 bytes
    /// of the auth HMAC — what an online-mode server sends to the session service.
    pub fn authentication_digest(&self) -> String {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.auth_key)
            .expect("HMAC accepts any key length");
        mac.update(&self.a_key);
        mac.update(&[SEPARATOR]);
        mac.update(&self.b_key);
        let digest = mac.finalize().into_bytes();
        base32_hex(&digest[..25])
    }

    /// `(server_to_client, client_to_server)` IVs derived from the integrity digest.
    pub fn iv_pair(&self) -> ([u8; 16], [u8; 16]) {
        let seed = java_array_hash(&self.integrity_digest());
        let mut random = LegacyRandom::new(i64::from(seed));
        (java_random_bytes(&mut random), java_random_bytes(&mut random))
    }

    /// `(inbound_key, outbound_key)` for the given side.
    pub fn stream_keys(&self, side: Side) -> ([u8; 16], [u8; 16]) {
        match side {
            Side::A => (self.stream_b_to_a, self.stream_a_to_b),
            Side::B => (self.stream_a_to_b, self.stream_b_to_a),
        }
    }
}

// ---------------------------------------------------------------------------
// Java LegacyRandom (for IV derivation)
// ---------------------------------------------------------------------------

pub struct LegacyRandom {
    state: u64,
}

impl LegacyRandom {
    const MULTIPLIER: u64 = 0x5DEECE66D;
    const MASK: u64 = (1 << 48) - 1;

    pub fn new(seed: i64) -> Self {
        Self {
            state: ((seed as u64) ^ Self::MULTIPLIER) & Self::MASK,
        }
    }

    fn stepped(&mut self, count: u32) -> i32 {
        self.state = self
            .state
            .wrapping_mul(Self::MULTIPLIER)
            .wrapping_add(11)
            & Self::MASK;
        (self.state >> (48 - count)) as i32
    }

    pub fn next_int(&mut self) -> i32 {
        self.stepped(32)
    }
}

/// `Arrays.hashCode(byte[])`: 31 * result + the signed byte, wrapping.
fn java_array_hash(bytes: &[u8]) -> i32 {
    let mut hash = 1i32;
    for &byte in bytes {
        hash = hash.wrapping_mul(31).wrapping_add(i32::from(byte as i8));
    }
    hash
}

/// `java.util.Random.nextBytes` for 16-byte IVs: four `nextInt` draws, LSB first.
fn java_random_bytes(random: &mut LegacyRandom) -> [u8; 16] {
    let mut out = [0u8; 16];
    for chunk in out.chunks_mut(4) {
        let mut value = random.next_int();
        for byte in chunk {
            *byte = value as u8;
            value >>= 8;
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Base32 hex (Apache Commons Codec hex alphabet)
// ---------------------------------------------------------------------------

fn base32_hex(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHIJKLMNOPQRSTUV";
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    for chunk in bytes.chunks(5) {
        let mut buffer = [0u8; 5];
        buffer[..chunk.len()].copy_from_slice(chunk);
        let value = u64::from(buffer[0]) << 32
            | u64::from(buffer[1]) << 24
            | u64::from(buffer[2]) << 16
            | u64::from(buffer[3]) << 8
            | u64::from(buffer[4]);
        let chars = chunk.len() * 8 / 5 + usize::from(chunk.len() % 5 != 0);
        for index in 0..chars {
            let shift = 35 - index * 5;
            out.push(char::from(ALPHABET[(value >> shift) as usize & 0x1f]));
        }
        for _ in chars..8 {
            out.push('=');
        }
    }
    out
}

// ---------------------------------------------------------------------------
// SHA1 server hash (legacy online-mode, pre-26.4)
// ---------------------------------------------------------------------------

/// `Crypt.digestData`: SHA1 of serverId + secret + public key, as a Java
/// `BigInteger` hex string (signed two's-complement).
pub fn server_hash(server_id: &str, secret: &[u8], public_key: &[u8]) -> String {
    let mut hasher = Sha1::new();
    hasher.update(server_id.as_bytes());
    hasher.update(secret);
    hasher.update(public_key);
    let digest = hasher.finalize();
    java_hex_digest(&digest)
}

/// `new BigInteger(digest).toString(16)`: signed two's-complement hex.
pub fn java_hex_digest(digest: &[u8]) -> String {
    let negative = digest.first().is_some_and(|b| b & 0x80 != 0);
    let mut magnitude = digest.to_vec();
    if negative {
        let mut carry = true;
        for b in magnitude.iter_mut().rev() {
            *b = !*b;
            if carry {
                let (v, c) = b.overflowing_add(1);
                *b = v;
                carry = c;
            }
        }
    }
    let hex: String = magnitude.iter().map(|b| format!("{b:02x}")).collect();
    let hex = hex.trim_start_matches('0');
    let hex = if hex.is_empty() { "0" } else { hex };
    if negative {
        format!("-{hex}")
    } else {
        hex.to_owned()
    }
}

// ---------------------------------------------------------------------------
// HMAC-SHA256 helper (Velocity forwarding signature)
// ---------------------------------------------------------------------------

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(value: &str) -> Vec<u8> {
        (0..value.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&value[at..at + 2], 16).expect("hex"))
            .collect()
    }

    #[test]
    fn x25519_rfc7748() {
        // RFC 7748 section 6.1
        let alice_secret = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let alice_public = hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
        let bob_secret = hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let bob_public = hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");

        let alice = KeyExchange::from_secret(alice_secret.try_into().unwrap());
        let bob = KeyExchange::from_secret(bob_secret.try_into().unwrap());

        assert_eq!(alice.public_key().to_vec(), alice_public);
        assert_eq!(bob.public_key().to_vec(), bob_public);

        let shared_alice = alice.agree(&bob.public_key()).unwrap();
        let shared_bob = bob.agree(&alice.public_key()).unwrap();
        assert_eq!(shared_alice, shared_bob);
        assert_eq!(
            shared_alice.to_vec(),
            hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
        );
    }

    #[test]
    fn x25519_der_round_trip() {
        let exchange = KeyExchange::from_secret([7; 32]);
        let der = exchange.public_key_der();
        assert_eq!(&der[..12], &X25519_SPKI_PREFIX);
        assert_eq!(public_key_from_der(&der).unwrap(), exchange.public_key());
        assert!(public_key_from_der(&der[..43]).is_err());
    }

    #[test]
    fn both_ends_derive_same_keys() {
        let server = KeyExchange::from_secret([1; 32]);
        let client = KeyExchange::from_secret([2; 32]);
        let info = SessionInfo {
            protocol: 779,
            salt: -1234567890123,
            authentication_requested: true,
        };
        let server_der = server.public_key_der();
        let client_der = client.public_key_der();

        let shared_server = server.agree(&client.public_key()).unwrap();
        let shared_client = client.agree(&server.public_key()).unwrap();
        assert_eq!(shared_server, shared_client);

        let keys_server = SessionKeys::derive(
            &shared_server,
            info,
            Peer { name: "server", key_der: &server_der },
            Peer { name: "Alex", key_der: &client_der },
        );
        let keys_client = SessionKeys::derive(
            &shared_client,
            info,
            Peer { name: "server", key_der: &server_der },
            Peer { name: "Alex", key_der: &client_der },
        );

        assert_eq!(keys_server.integrity_digest(), keys_client.integrity_digest());
        assert_eq!(keys_server.iv_pair(), keys_client.iv_pair());
        assert_eq!(keys_server.authentication_digest(), keys_client.authentication_digest());

        let (s_in, s_out) = keys_server.stream_keys(Side::A);
        let (c_in, c_out) = keys_client.stream_keys(Side::B);
        assert_eq!(s_in, c_out); // server inbound == client outbound
        assert_eq!(s_out, c_in); // server outbound == client inbound
    }

    #[test]
    fn integrity_digest_verification() {
        let server = KeyExchange::from_secret([1; 32]);
        let client = KeyExchange::from_secret([2; 32]);
        let info = SessionInfo {
            protocol: 779,
            salt: 42,
            authentication_requested: true,
        };
        let server_der = server.public_key_der();
        let client_der = client.public_key_der();
        let shared = server.agree(&client.public_key()).unwrap();
        let keys = SessionKeys::derive(
            &shared,
            info,
            Peer { name: "server", key_der: &server_der },
            Peer { name: "Alex", key_der: &client_der },
        );
        let digest = keys.integrity_digest();
        assert!(keys.verify_integrity_digest(&digest));
        let mut bad = digest;
        bad[0] ^= 1;
        assert!(!keys.verify_integrity_digest(&bad));
    }

    #[test]
    fn cfb8_round_trip() {
        let key = [0x42u8; 16];
        let iv = [0x24u8; 16];
        let plaintext = b"hello minecraft world!";

        let mut encryptor = Cfb8::new(&key, &iv);
        let mut ciphertext = plaintext.to_vec();
        encryptor.encrypt(&mut ciphertext);
        assert_ne!(ciphertext, plaintext);

        let mut decryptor = Cfb8::new(&key, &iv);
        decryptor.decrypt(&mut ciphertext);
        assert_eq!(ciphertext, plaintext);
    }

    #[test]
    fn cfb8_streams_are_independent() {
        // Encrypting with one Cfb8 and decrypting with a fresh one at a
        // different offset must not match (stream cipher state matters).
        let key = [0x11u8; 16];
        let iv = [0x22u8; 16];
        let data = b"stream cipher test data 12345";

        let mut enc = Cfb8::new(&key, &iv);
        let mut ct = data.to_vec();
        enc.encrypt(&mut ct);

        // Decrypt from the start: OK
        let mut dec = Cfb8::new(&key, &iv);
        let mut pt = ct.clone();
        dec.decrypt(&mut pt);
        assert_eq!(pt, data);

        // Decrypt starting mid-stream: garbage
        let mut dec2 = Cfb8::new(&key, &iv);
        let mut partial = ct[5..].to_vec();
        dec2.decrypt(&mut partial);
        assert_ne!(&partial[..], &data[5..]);
    }

    #[test]
    fn hmac_sha256_known_vector() {
        // RFC 4231 test case 1
        let key = [0x0bu8; 20];
        let data = b"Hi There";
        let expected = hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
        assert_eq!(hmac_sha256(&key, data).to_vec(), expected);
    }

    #[test]
    fn legacy_random_java_compat() {
        // Java: new Random(42L).nextInt() == -1170105035
        let mut r = LegacyRandom::new(42);
        assert_eq!(r.next_int(), -1170105035);
        // Java: new Random(42L).nextInt() twice
        let mut r2 = LegacyRandom::new(42);
        assert_eq!(r2.next_int(), -1170105035);
        assert_eq!(r2.next_int(), 234785527);
    }

    #[test]
    fn java_hex_digest_signed() {
        // Positive digest (high bit clear)
        assert_eq!(java_hex_digest(&[0x01, 0x02, 0x03]), "10203");
        // Negative digest (high bit set): two's complement
        assert_eq!(java_hex_digest(&[0x80u8]), "-80");
        assert_eq!(java_hex_digest(&[0xffu8]), "-1");
        // Leading zeros trimmed
        assert_eq!(java_hex_digest(&[0x00, 0x00, 0x0a]), "a");
    }

    #[test]
    fn base32_hex_encoding() {
        assert_eq!(base32_hex(&[0u8; 5]), "00000000");
        assert_eq!(base32_hex(&[0xffu8; 5]), "VVVVVVVV");
    }
}
