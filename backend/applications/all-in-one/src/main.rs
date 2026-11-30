//! all-in-one: see `docs/backend-architecture.md`.
//! Usage: `all-in-one [config.toml]` runs it; `all-in-one admin <command...>` administers a running instance.

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    cryptiom_server_runtime::main_entry(cryptiom_server_runtime::Role::Both).await
}
