//! horizon-proxy: a Rust-native Minecraft proxy for horizon-server backends.
//!
//! Speaks Velocity modern forwarding (`velocity:player_info`, HMAC-SHA256)
//! so horizon-server backends can sit behind it with `online_mode = false`
//! and a shared `forwarding.secret`.

mod backend;
mod config;
mod conn;
mod crypto;
mod forwarding;
mod keepalive;
mod login;
mod plugin;
mod proto;
mod proxy;
mod session;
mod status;
mod switch;
mod wire;

use std::path::PathBuf;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive("horizon_proxy=info".parse().unwrap()),
        )
        .init();

    let dir = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));

    let config = match config::Config::load(&dir) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("failed to load config: {e}");
            std::process::exit(1);
        }
    };

    let secret = match config::Config::load_or_generate_secret(&dir, &config.forwarding_secret_file) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("failed to load forwarding secret: {e}");
            std::process::exit(1);
        }
    };

    let proxy = proxy::Proxy::new(config, secret);
    if let Err(e) = proxy.run().await {
        eprintln!("proxy error: {e}");
        std::process::exit(1);
    }
}
