//! Plugin API: compile-time Rust plugins with an event system.
//!
//! Plugins register with the proxy at startup and receive events as players
//! connect, chat, switch servers, and send/receive packets. Events can be
//! cancelled or modified by plugins.
//!
//! A future JVM sidecar could bridge Velocity (Java) plugins to this API by
//! translating Velocity events into these Rust events over IPC.

use std::sync::Arc;

// ---------------------------------------------------------------------------
// Event results
// ---------------------------------------------------------------------------

/// What a plugin returns from an event handler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventResult {
    /// Continue processing (other plugins still see the event).
    Pass,
    /// Cancel the action (e.g. block a login, cancel a server switch).
    Deny,
}

impl Default for EventResult {
    fn default() -> Self {
        Self::Pass
    }
}

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------

/// A player is about to log in. Plugins can deny the login.
pub struct LoginEvent {
    pub name: String,
    pub uuid: u128,
    pub address: String,
    pub online_mode: bool,
    /// Set by plugins to deny the login with a reason.
    pub deny_reason: Option<String>,
}

impl LoginEvent {
    pub fn deny(&mut self, reason: impl Into<String>) {
        self.deny_reason = Some(reason.into());
    }
}

/// A player has joined the proxy and connected to a backend.
pub struct PlayerJoinEvent {
    pub name: String,
    pub uuid: u128,
    pub server: String,
}

/// A player is leaving the proxy.
pub struct PlayerLeaveEvent {
    pub name: String,
    pub uuid: u128,
    pub server: String,
}

/// A player is about to switch from one backend server to another.
/// Plugins can deny the switch.
pub struct ServerSwitchEvent {
    pub name: String,
    pub uuid: u128,
    pub from_server: String,
    pub to_server: String,
    pub deny_reason: Option<String>,
}

impl ServerSwitchEvent {
    pub fn deny(&mut self, reason: impl Into<String>) {
        self.deny_reason = Some(reason.into());
    }
}

/// A player has switched to a new backend server.
pub struct ServerSwitchedEvent {
    pub name: String,
    pub uuid: u128,
    pub from_server: String,
    pub to_server: String,
}

/// A player sent a chat message. Plugins can cancel it.
pub struct ChatEvent {
    pub name: String,
    pub uuid: u128,
    pub message: String,
    pub cancelled: bool,
}

impl ChatEvent {
    pub fn cancel(&mut self) {
        self.cancelled = true;
    }
}

/// A player sent a command (chat starting with '/'). Plugins can cancel it
/// or handle it themselves (returning `EventResult::Deny` marks it handled).
pub struct CommandEvent {
    pub name: String,
    pub uuid: u128,
    /// The command without the leading '/'.
    pub command: String,
    pub args: Vec<String>,
    pub cancelled: bool,
}

impl CommandEvent {
    pub fn cancel(&mut self) {
        self.cancelled = true;
    }
}

/// A raw packet is being relayed. Plugins can observe or cancel it.
/// Fired for both client→backend and backend→client directions.
pub struct PacketEvent {
    pub name: String,
    pub uuid: u128,
    pub direction: PacketDirection,
    pub state: ConnectionState,
    pub packet_id: i32,
    pub cancelled: bool,
}

impl PacketEvent {
    pub fn cancel(&mut self) {
        self.cancelled = true;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketDirection {
    ClientToBackend,
    BackendToClient,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionState {
    Configuration,
    Play,
}

// ---------------------------------------------------------------------------
// Plugin context
// ---------------------------------------------------------------------------

/// Shared state plugins can access.
pub struct PluginContext {
    /// Online player count.
    pub online_players: Arc<std::sync::atomic::AtomicU32>,
    /// Configured backend server names.
    pub server_names: Vec<String>,
}

impl PluginContext {
    pub fn online_player_count(&self) -> u32 {
        self.online_players.load(std::sync::atomic::Ordering::Relaxed)
    }
}

// ---------------------------------------------------------------------------
// Plugin trait
// ---------------------------------------------------------------------------

/// A proxy plugin. All methods have default no-op implementations;
/// plugins override only what they need.
#[allow(unused_variables)]
pub trait Plugin: Send + Sync {
    /// Unique plugin name.
    fn name(&self) -> &str;

    /// Called once at proxy startup.
    fn on_load(&self, ctx: &PluginContext) {}

    /// Called when the proxy shuts down.
    fn on_unload(&self, ctx: &PluginContext) {}

    /// A player is about to log in. Return `Deny` to reject.
    fn on_login(&self, ctx: &PluginContext, event: &mut LoginEvent) -> EventResult {
        EventResult::Pass
    }

    /// A player joined a backend server.
    fn on_player_join(&self, ctx: &PluginContext, event: &PlayerJoinEvent) {}

    /// A player left the proxy.
    fn on_player_leave(&self, ctx: &PluginContext, event: &PlayerLeaveEvent) {}

    /// A player is about to switch servers. Return `Deny` to block.
    fn on_server_switch(&self, ctx: &PluginContext, event: &mut ServerSwitchEvent) -> EventResult {
        EventResult::Pass
    }

    /// A player has switched servers.
    fn on_server_switched(&self, ctx: &PluginContext, event: &ServerSwitchedEvent) {}

    /// A player sent a chat message.
    fn on_chat(&self, ctx: &PluginContext, event: &mut ChatEvent) -> EventResult {
        EventResult::Pass
    }

    /// A player sent a command.
    fn on_command(&self, ctx: &PluginContext, event: &mut CommandEvent) -> EventResult {
        EventResult::Pass
    }

    /// A packet is being relayed.
    fn on_packet(&self, ctx: &PluginContext, event: &mut PacketEvent) -> EventResult {
        EventResult::Pass
    }
}

// ---------------------------------------------------------------------------
// Plugin manager
// ---------------------------------------------------------------------------

/// Manages registered plugins and dispatches events.
pub struct PluginManager {
    plugins: Vec<Arc<dyn Plugin>>,
    ctx: PluginContext,
}

impl PluginManager {
    pub fn new(ctx: PluginContext) -> Self {
        Self {
            plugins: Vec::new(),
            ctx,
        }
    }

    pub fn register(&mut self, plugin: Arc<dyn Plugin>) {
        tracing::info!("registering plugin: {}", plugin.name());
        plugin.on_load(&self.ctx);
        self.plugins.push(plugin);
    }

    pub fn plugin_names(&self) -> Vec<&str> {
        self.plugins.iter().map(|p| p.name()).collect()
    }

    pub fn unload_all(&self) {
        for plugin in &self.plugins {
            plugin.on_unload(&self.ctx);
        }
    }

    /// Dispatch a login event. Returns the deny reason if any plugin denied.
    pub fn fire_login(&self, event: &mut LoginEvent) -> Option<String> {
        for plugin in &self.plugins {
            if plugin.on_login(&self.ctx, event) == EventResult::Deny {
                if event.deny_reason.is_none() {
                    event.deny_reason = Some(format!("Denied by plugin {}", plugin.name()));
                }
            }
            if event.deny_reason.is_some() {
                return event.deny_reason.clone();
            }
        }
        None
    }

    pub fn fire_player_join(&self, event: &PlayerJoinEvent) {
        for plugin in &self.plugins {
            plugin.on_player_join(&self.ctx, event);
        }
    }

    pub fn fire_player_leave(&self, event: &PlayerLeaveEvent) {
        for plugin in &self.plugins {
            plugin.on_player_leave(&self.ctx, event);
        }
    }

    /// Dispatch a server switch event. Returns the deny reason if denied.
    pub fn fire_server_switch(&self, event: &mut ServerSwitchEvent) -> Option<String> {
        for plugin in &self.plugins {
            if plugin.on_server_switch(&self.ctx, event) == EventResult::Deny {
                if event.deny_reason.is_none() {
                    event.deny_reason = Some(format!("Denied by plugin {}", plugin.name()));
                }
            }
            if event.deny_reason.is_some() {
                return event.deny_reason.clone();
            }
        }
        None
    }

    pub fn fire_server_switched(&self, event: &ServerSwitchedEvent) {
        for plugin in &self.plugins {
            plugin.on_server_switched(&self.ctx, event);
        }
    }

    /// Dispatch a chat event. Returns true if cancelled.
    pub fn fire_chat(&self, event: &mut ChatEvent) -> bool {
        for plugin in &self.plugins {
            plugin.on_chat(&self.ctx, event);
            if event.cancelled {
                return true;
            }
        }
        event.cancelled
    }

    /// Dispatch a command event. Returns true if cancelled/handled.
    pub fn fire_command(&self, event: &mut CommandEvent) -> bool {
        for plugin in &self.plugins {
            if plugin.on_command(&self.ctx, event) == EventResult::Deny {
                event.cancelled = true;
            }
            if event.cancelled {
                return true;
            }
        }
        event.cancelled
    }

    /// Dispatch a packet event. Returns true if cancelled.
    pub fn fire_packet(&self, event: &mut PacketEvent) -> bool {
        for plugin in &self.plugins {
            if plugin.on_packet(&self.ctx, event) == EventResult::Deny {
                event.cancelled = true;
            }
            if event.cancelled {
                return true;
            }
        }
        event.cancelled
    }
}

// ---------------------------------------------------------------------------
// Built-in plugins
// ---------------------------------------------------------------------------

/// A simple plugin that logs all events. Useful for debugging.
pub struct LoggingPlugin;

impl Plugin for LoggingPlugin {
    fn name(&self) -> &str {
        "logging"
    }

    fn on_player_join(&self, _ctx: &PluginContext, event: &PlayerJoinEvent) {
        tracing::info!("[plugin] {} joined {}", event.name, event.server);
    }

    fn on_player_leave(&self, _ctx: &PluginContext, event: &PlayerLeaveEvent) {
        tracing::info!("[plugin] {} left {}", event.name, event.server);
    }

    fn on_server_switched(&self, _ctx: &PluginContext, event: &ServerSwitchedEvent) {
        tracing::info!(
            "[plugin] {} switched from {} to {}",
            event.name,
            event.from_server,
            event.to_server
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU32;

    fn test_ctx() -> PluginContext {
        PluginContext {
            online_players: Arc::new(AtomicU32::new(0)),
            server_names: vec!["lobby".into(), "survival".into()],
        }
    }

    struct DenyLoginPlugin;
    impl Plugin for DenyLoginPlugin {
        fn name(&self) -> &str {
            "deny_login"
        }
        fn on_login(&self, _ctx: &PluginContext, event: &mut LoginEvent) -> EventResult {
            if event.name == "BadPlayer" {
                event.deny("Banned");
                EventResult::Deny
            } else {
                EventResult::Pass
            }
        }
    }

    struct CancelSwitchPlugin;
    impl Plugin for CancelSwitchPlugin {
        fn name(&self) -> &str {
            "cancel_switch"
        }
        fn on_server_switch(&self, _ctx: &PluginContext, event: &mut ServerSwitchEvent) -> EventResult {
            if event.to_server == "blocked" {
                event.deny("That server is blocked");
                EventResult::Deny
            } else {
                EventResult::Pass
            }
        }
    }

    #[test]
    fn login_event_deny() {
        let mut mgr = PluginManager::new(test_ctx());
        mgr.register(Arc::new(DenyLoginPlugin));

        let mut good = LoginEvent {
            name: "GoodPlayer".into(),
            uuid: 1,
            address: "127.0.0.1".into(),
            online_mode: true,
            deny_reason: None,
        };
        assert!(mgr.fire_login(&mut good).is_none());

        let mut bad = LoginEvent {
            name: "BadPlayer".into(),
            uuid: 2,
            address: "127.0.0.1".into(),
            online_mode: true,
            deny_reason: None,
        };
        assert_eq!(mgr.fire_login(&mut bad).as_deref(), Some("Banned"));
    }

    #[test]
    fn server_switch_deny() {
        let mut mgr = PluginManager::new(test_ctx());
        mgr.register(Arc::new(CancelSwitchPlugin));

        let mut allowed = ServerSwitchEvent {
            name: "Alex".into(),
            uuid: 1,
            from_server: "lobby".into(),
            to_server: "survival".into(),
            deny_reason: None,
        };
        assert!(mgr.fire_server_switch(&mut allowed).is_none());

        let mut blocked = ServerSwitchEvent {
            name: "Alex".into(),
            uuid: 1,
            from_server: "lobby".into(),
            to_server: "blocked".into(),
            deny_reason: None,
        };
        assert_eq!(
            mgr.fire_server_switch(&mut blocked).as_deref(),
            Some("That server is blocked")
        );
    }

    #[test]
    fn chat_cancellation() {
        struct ChatFilter;
        impl Plugin for ChatFilter {
            fn name(&self) -> &str {
                "chat_filter"
            }
            fn on_chat(&self, _ctx: &PluginContext, event: &mut ChatEvent) -> EventResult {
                if event.message.contains("badword") {
                    event.cancel();
                }
                EventResult::Pass
            }
        }

        let mut mgr = PluginManager::new(test_ctx());
        mgr.register(Arc::new(ChatFilter));

        let mut clean = ChatEvent {
            name: "Alex".into(),
            uuid: 1,
            message: "hello".into(),
            cancelled: false,
        };
        assert!(!mgr.fire_chat(&mut clean));

        let mut dirty = ChatEvent {
            name: "Alex".into(),
            uuid: 1,
            message: "say badword".into(),
            cancelled: false,
        };
        assert!(mgr.fire_chat(&mut dirty));
    }

    #[test]
    fn plugin_registration() {
        let mut mgr = PluginManager::new(test_ctx());
        mgr.register(Arc::new(LoggingPlugin));
        assert_eq!(mgr.plugin_names(), vec!["logging"]);
    }
}
