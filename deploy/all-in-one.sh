#!/usr/bin/env bash
# Runs the single-process server (identity, guild host and voice relay in one) until you stop it (Ctrl-C).
# State lives in $CRYPTIOM_ALLINONE_DIR (default ~/.cache/cryptiom-allinone), so links and accounts survive a restart.
# A new server makes no registration code: its first account needs the one-time SETUP CODE it prints (that account becomes the admin, and makes the codes for
# everyone else from Settings, Identity Server). Its ports are the example config's (7442-7444); deploy/test-realm.sh uses 7542-7544, so both can run.
#
#   deploy/all-in-one.sh [target-dir]       (build first: `cargo build --release -p cryptiom-all-in-one`)
# CRYPTIOM_PROFILE=debug runs the debug binary.
set -euo pipefail
B="${1:-${CARGO_TARGET_DIR:-target}}"
BIN="$B/${CRYPTIOM_PROFILE:-release}/cryptiom-all-in-one"
[ -x "$BIN" ] || { echo "no server at $BIN: build it first (task: All-in-one server: start, which builds it)" >&2; exit 1; }
W="${CRYPTIOM_ALLINONE_DIR:-$HOME/.cache/cryptiom-allinone}"
# Windows (MSYS2 or Git Bash): the config file below names this folder, and the server is a Windows program, so it needs C:/... rather than /c/...
command -v cygpath >/dev/null 2>&1 && W="$(cygpath -m "$W")"
mkdir -p "$W"
if ss -ltn 2>/dev/null | grep -qE '127\.0\.0\.1:(7442|7443|7444)\b'; then
  echo "Something is already listening on 7442-7444 (a running all-in-one server?). Stop it first (Zed task: Stop servers)." >&2
  exit 1
fi
HERE="$(cd "$(dirname "$0")/.." && pwd)"
[ -e "$W/all-in-one.toml" ] || sed "s|data_dir = \"./dev-data\"|data_dir = \"$W/data\"|" "$HERE/deploy/examples/dev.toml" > "$W/all-in-one.toml"
CRYPTIOM_CONFIG="$W/all-in-one.toml"; export CRYPTIOM_CONFIG
"$BIN" "$W/all-in-one.toml" 2>&1 | tee "$W/log" &
SERVER=$!
trap 'kill $SERVER 2>/dev/null || true' EXIT INT TERM
# Say what the first account needs: wait for the server to print its setup code, then repeat it where it is easy to see.
for _ in $(seq 1 100); do
  # (`|| true`: until the server has printed it there is nothing to find, and that must not stop the script under `set -e`.)
  SETUP="$( { grep "setup code" "$W/log" 2>/dev/null || true; } | head -1 | sed 's/.*: *//')"
  if [ -n "$SETUP" ]; then
    # A server that already has its first account prints "not needed (...)" instead of a code: there is nothing to tell then.
    case "$SETUP" in
      "not needed"*) ;;
      *)
        echo
        echo "The FIRST account needs the setup code (it becomes the admin): ${SETUP}"
        ;;
    esac
    break
  fi
  sleep 0.3
done
wait $SERVER
