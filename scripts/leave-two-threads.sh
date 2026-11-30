#!/bin/sh
# Cargo's runner for tests and `cargo run`: the test harness gets every thread of the machine except two, so audio and video keep playing.
# (Compiling is limited by `build.jobs = -2` in .cargo/config.toml; the test harness has no such setting, hence this.)
n=$(nproc 2>/dev/null || echo 4)
n=$((n - 2))
[ "$n" -lt 1 ] && n=1
RUST_TEST_THREADS="${RUST_TEST_THREADS:-$n}"
export RUST_TEST_THREADS
exec "$@"
