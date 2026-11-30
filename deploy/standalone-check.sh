#!/usr/bin/env bash
# Stands up the three servers as SEPARATE processes (identity, guild, voice relay), wired together only through the
# files each one generates, then runs the smoke test (accounts, a guild, an invite, chat, and a voice call) against
# them. This is the check that the standalone deployment really works.
#
#   deploy/standalone-check.sh [target-dir]       (target-dir is where `cargo build` put the binaries)
set -euo pipefail
B="${1:-${CARGO_TARGET_DIR:-target}}"
T="$B/debug"
# The smoke test does a lot of key derivation; the release build is much quicker.
SMOKE="$B/release/examples/smoke"; [ -x "$SMOKE" ] || SMOKE="$T/examples/smoke"
W="${CRYPTIOM_CHECK_DIR:-$HOME/.cache/cryptiom-standalone}"
rm -rf "$W"; mkdir -p "$W/identity" "$W/guild" "$W/relay"
PIDS=()
cleanup() { for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT

wait_for() { for _ in $(seq 1 100); do [ -e "$1" ] && return 0; sleep 0.1; done; echo "timed out waiting for $1" >&2; exit 1; }
link() { grep "enroll ($1)" "$2" | sed 's/.*: //'; }

echo "== identity server"
cat > "$W/identity/identity.toml" <<EOF
profile = "personal"
data_dir = "$W/identity/data"
[tls]
mode = "private"
hosts = ["127.0.0.1"]
[identity]
listen = "127.0.0.1:7542"
registration = { policy = "invite-only" }
EOF
"$T/cryptiom-identity-server" "$W/identity/identity.toml" > "$W/identity/log" 2>&1 & PIDS+=($!)
wait_for "$W/identity/data/guild-server.toml"

echo "== guild server (configured only from the identity server's generated file: it learns the realm from the link in it)"
sed -e "s|data_dir = \"./guild-data\".*|data_dir = \"$W/guild/data\"|" \
    -e 's|hosts = \["GUILD-HOST"\].*|hosts = ["127.0.0.1"]|' \
    -e 's|listen = "0.0.0.0:7443"|listen = "127.0.0.1:7543"|' \
    "$W/identity/data/guild-server.toml" > "$W/guild/guild.toml"
"$T/cryptiom-guild-server" "$W/guild/guild.toml" > "$W/guild/log" 2>&1 & G=$!; PIDS+=($G)
wait_for "$W/guild/data/relay.toml"
kill $G; wait $G 2>/dev/null || true   # the guild's keys now exist; restart once the relay is known

echo "== voice relay (configured only from the guild server's generated file)"
sed -e "s|data_dir = \"./relay-data\".*|data_dir = \"$W/relay/data\"|" \
    -e 's|hosts = \["RELAY-HOST"\].*|hosts = ["127.0.0.1"]|' \
    -e 's|listen = "0.0.0.0:7444"|listen = "127.0.0.1:7544"|' \
    "$W/guild/data/relay.toml" > "$W/relay/relay.toml"
"$T/cryptiom-voice-relay" "$W/relay/relay.toml" > "$W/relay/log" 2>&1 & PIDS+=($!)
wait_for "$W/relay/data/relay.pub"
cat >> "$W/guild/guild.toml" <<EOF

[guild.media_relay]
address = "127.0.0.1:7544"
public_key = "$(tr -d '\n' < "$W/relay/data/relay.pub")"
EOF
# TOML: the table above must follow [guild]; the generated file ends with [[guild.identity_sources]], which is fine.
"$T/cryptiom-guild-server" "$W/guild/guild.toml" > "$W/guild/log" 2>&1 & PIDS+=($!)
for _ in $(seq 1 100); do grep -q "ready; press Ctrl-C" "$W/guild/log" 2>/dev/null && break; sleep 0.1; done

echo "== smoke test against the three processes"
"$SMOKE" "$(link identity "$W/identity/log")" "$(link guild "$W/guild/log")" "$( { grep "setup code" "$W/identity/log" || true; } | head -1 | sed "s/.*: *//")" voice
