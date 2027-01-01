# horizon-proxy

A Rust-native Minecraft proxy designed to sit in front of [horizon-server](https://github.com/horizon-rust/horizon)
backends, speaking **Velocity modern forwarding** (`velocity:player_info`, HMAC-SHA256).

It fills the same role as [Velocity](https://papermc.io/software/velocity) — accept player connections,
authenticate them, and forward them to backend servers — but written in Rust and built specifically for the
Horizon ecosystem.

## Status

**MVP / work in progress.** Currently implemented:

- [x] Status ping (MOTD, player count, version info)
- [x] Login — offline mode (accept any name, derive offline UUID)
- [x] Login — online mode (X25519 key exchange + Mojang session verification)
- [x] Velocity modern forwarding to horizon-server backends (HMAC-SHA256 signed)
- [x] Compression (zlib, configurable threshold)
- [x] Encryption (AES/CFB8 with X25519/HKDF key schedule for 26.4+)
- [x] Bidirectional packet relay between client and backend
- [ ] Server switching (move players between backends without reconnecting)
- [ ] Plugin API
- [ ] Legacy/Bungeeguard forwarding modes
- [ ] Protocol 777 (26.3) login — currently targets 779 (26.4.1)

## Protocol support

| Minecraft version | Protocol | Status |
|---|---|---|
| 26.4.1 | 779 | Target |
| 26.3 | 777 | Packet IDs defined, login not yet implemented |

## Setup

```sh
cargo build --release
./target/release/horizon-proxy /path/to/proxy-folder
```

On first run it writes `proxy.toml` and `forwarding.secret` into the folder.

### Backend setup (horizon-server)

On each horizon-server backend:

1. Set `online_mode = false` in `server.toml`
2. Copy the contents of `forwarding.secret` into a file `forwarding.secret` in the server folder
3. Bind the server to `127.0.0.1` or a private network — only the proxy should reach it
4. Restart. The log should say `Velocity player information forwarding is on`

### Configuration (`proxy.toml`)

```toml
bind = "0.0.0.0:25565"
motd = "&aA horizon-proxy server"
max_players = 100
online_mode = true              # true: authenticate with Microsoft; false: offline
compression_threshold = 256     # -1 to disable
compression_level = -1          # -1 for zlib default
forwarding_secret_file = "forwarding.secret"
try_servers = ["lobby"]

[[servers]]
name = "lobby"
address = "127.0.0.1:25566"

[[servers]]
name = "survival"
address = "127.0.0.1:25567"
```

## Architecture

```
src/
├── main.rs       — entry point, config loading
├── proxy.rs      — connection accept, handshake dispatch, login orchestration
├── config.rs     — proxy.toml parsing, forwarding secret management
├── wire.rs       — VarInt/VarLong/strings/UUID wire format primitives
├── proto.rs      — packet IDs for protocol 779 (26.4.1)
├── crypto.rs     — AES/CFB8, X25519, HKDF-SHA256, HMAC-SHA256, Java LegacyRandom
├── conn.rs       — frame encoding/decoding, compression, encryption (split read/write state)
├── login.rs      — client-facing login: handshake, key exchange, login success
├── backend.rs    — backend connection + Velocity modern forwarding handshake
├── forwarding.rs — Velocity modern forwarding encode/sign (velocity:player_info)
├── status.rs     — server list ping
└── session.rs    — bidirectional packet relay between client and backend
```

### Velocity modern forwarding

The proxy connects to each backend as a client. After Login Start, the backend sends a
login plugin request on `velocity:player_info`; the proxy answers with an HMAC-SHA256
signature (over the shared `forwarding.secret`) followed by the player's real UUID, name,
address, and profile properties (skins). This is exactly what horizon-server expects —
see [horizon's velocity-forwarding.md](https://github.com/horizon-rust/horizon/blob/main/docs/velocity-forwarding.md).

## License

GPL-3.0-only. Not an official Minecraft product. Not approved by or associated with Mojang or Microsoft.
