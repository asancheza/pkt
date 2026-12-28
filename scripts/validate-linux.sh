#!/bin/sh
set -eu
cd "$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)"
if [ "$(uname -s)" != Linux ]; then
    echo "This validation entry point requires Linux." >&2
    exit 1
fi
cargo fmt --check
cargo test --all-targets
cargo clippy --all-targets -- -D warnings
cargo run --quiet --release --example benchmark -- "${PKT_BENCH_PACKETS:-100000}"
if [ "${PKT_TEST_LIVE:-0}" = 1 ]; then
    # Run only in an isolated network namespace/container, never against public targets.
    # Root test launch requires NET_RAW, SETUID, SETGID and KILL capabilities.
    cargo test --test cli -- --ignored --test-threads=1 --nocapture
fi
