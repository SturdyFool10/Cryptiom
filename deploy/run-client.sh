#!/usr/bin/env bash
# Runs the release client natively (Wayland where available; set nothing to force a video driver).
# It starts from a scratch directory outside the workspace, because the engine writes cache and shader folders into its
# working directory and those must not land inside the cargo workspace.
#
#   deploy/run-client.sh [target-dir]       (build first: `cargo build --release -p cryptiom-app`)
# CRYPTIOM_PROFILE=debug runs the debug build instead (`cargo build -p cryptiom-app`).
set -euo pipefail
B="${1:-${CARGO_TARGET_DIR:-target}}"
BIN="$(cd "$B" && pwd)/${CRYPTIOM_PROFILE:-release}/cryptiom-app"
[ -x "$BIN" ] || { echo "no client at $BIN: build it first (task: Build client (release), or Run client, which builds it)" >&2; exit 1; }
RUN="${CRYPTIOM_RUN_DIR:-$HOME/.cache/cryptiom-run}"
mkdir -p "$RUN"
cd "$RUN"
exec "$BIN"
