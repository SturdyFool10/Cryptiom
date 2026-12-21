//! voice-relay: forwards end-to-end encrypted call media between participants.
//! Usage: `voice-relay [config.toml]` with a `[relay]` section; see `docs/backend-architecture.md`.

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    server_runtime::main_entry(server_runtime::Role::Relay).await
}
