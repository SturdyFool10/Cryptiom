#!/usr/bin/env bash
# Runs a throwaway realm (identity server), guild host and voice relay on this machine, as three processes, and keeps them
# running until you stop this script (Ctrl-C). Prints the two links to paste into the app and a registration code.
#
#   deploy/test-realm.sh [target-dir]       (release binaries; `cargo build --release -p cryptiom-identity-server -p cryptiom-guild-server -p cryptiom-voice-relay` first)
# State is kept in $CRYPTIOM_TEST_DIR (default ~/.cache/cryptiom-testrealm) between runs, so the links and accounts survive a restart.
# CRYPTIOM_PROFILE=debug uses the debug binaries (the same without `--release`).
# Set CRYPTIOM_TEST_FRESH=1 to start from nothing (new links).
set -euo pipefail
B="${1:-${CARGO_TARGET_DIR:-target}}"
T="$B/${CRYPTIOM_PROFILE:-release}"
W="${CRYPTIOM_TEST_DIR:-$HOME/.cache/cryptiom-testrealm}"
[ "${CRYPTIOM_TEST_FRESH:-0}" = 1 ] && rm -rf "$W"
mkdir -p "$W/identity" "$W/guild" "$W/relay"
PIDS=()
# A realm that is still running holds the database and the ports: say so instead of failing with a lock error.
if ss -ltn 2>/dev/null | grep -qE '127\.0\.0\.1:(7542|7543|7544)\b'; then
  echo "A test realm (or something else) is already listening on 7542-7544. Stop it first (Zed task: Stop servers), or use the links in $W/LINKS.txt." >&2
  exit 1
fi
cleanup() { for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT INT TERM
wait_for() { for _ in $(seq 1 100); do [ -e "$1" ] && return 0; sleep 0.1; done; echo "timed out waiting for $1" >&2; exit 1; }
link() { grep "enroll ($1)" "$2" | sed 's/.*: //' || { echo "no link in $2; its last lines:" >&2; tail -n 5 "$2" >&2; exit 1; }; }

cat > "$W/identity/identity.toml" <<TOML
profile = "personal"
data_dir = "$W/identity/data"
[tls]
mode = "private"
hosts = ["127.0.0.1"]
[identity]
listen = "127.0.0.1:7542"
registration = { policy = "invite-only" }
TOML
"$T/cryptiom-identity-server" "$W/identity/identity.toml" > "$W/identity/log" 2>&1 & PIDS+=($!)
wait_for "$W/identity/data/guild-server.toml"

sed -e "s|data_dir = \"./guild-data\".*|data_dir = \"$W/guild/data\"|" -e 's|hosts = \["GUILD-HOST"\].*|hosts = ["127.0.0.1"]|' -e 's|listen = "0.0.0.0:7443"|listen = "127.0.0.1:7543"|' "$W/identity/data/guild-server.toml" > "$W/guild/guild.toml"
"$T/cryptiom-guild-server" "$W/guild/guild.toml" > "$W/guild/log" 2>&1 & G=$!
wait_for "$W/guild/data/relay.toml"
kill $G; wait $G 2>/dev/null || true

sed -e "s|data_dir = \"./relay-data\".*|data_dir = \"$W/relay/data\"|" -e 's|hosts = \["RELAY-HOST"\].*|hosts = ["127.0.0.1"]|' -e 's|listen = "0.0.0.0:7444"|listen = "127.0.0.1:7544"|' "$W/guild/data/relay.toml" > "$W/relay/relay.toml"
"$T/cryptiom-voice-relay" "$W/relay/relay.toml" > "$W/relay/log" 2>&1 & PIDS+=($!)
wait_for "$W/relay/data/relay.pub"
cat >> "$W/guild/guild.toml" <<TOML

[guild.media_relay]
address = "127.0.0.1:7544"
public_key = "$(tr -d '\n' < "$W/relay/data/relay.pub")"
TOML
"$T/cryptiom-guild-server" "$W/guild/guild.toml" > "$W/guild/log" 2>&1 & PIDS+=($!)
for _ in $(seq 1 100); do grep -q "ready; press Ctrl-C" "$W/guild/log" 2>/dev/null && break; sleep 0.1; done

{
  echo "REALM LINK (Your server's link when making an account):"
  link identity "$W/identity/log"
  echo
  echo "GUILD HOST LINK (when creating a community):"
  link guild "$W/guild/log"
  echo
  SETUP="$( { grep "setup code" "$W/identity/log" || true; } | head -1 | sed 's/.*: *//')"
  # Only while the server waits for its first account: afterwards the console says "not needed" and there is no code to give.
  case "$SETUP" in
    ""|"not needed"*) ;;
    *)
      echo "SETUP CODE (the FIRST account on this server needs it; that account becomes the admin): ${SETUP}"
      echo "Everyone after the first needs a code the admin makes (Settings, Identity Server)."
      ;;
  esac
} | tee "$W/LINKS.txt"
echo
echo "Running. Stop with Ctrl-C."
wait
