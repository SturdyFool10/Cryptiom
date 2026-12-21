//! guild-server: see `docs/backend-architecture.md`.
//! Usage: `guild-server [config.toml]` runs it; `guild-server admin <command...>` administers a running instance.

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    server_runtime::main_entry(server_runtime::Role::Guild).await
}
