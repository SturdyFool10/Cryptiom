//! identity-server: see `docs/backend-architecture.md`.
//! Usage: `identity-server [config.toml]` runs it; `identity-server admin <command...>` administers a running instance.

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    cryptiom_server_runtime::main_entry(cryptiom_server_runtime::Role::Identity).await
}
