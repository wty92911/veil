# Single entry point for all quality gates. Must be green before any task is "done".
gate:
    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo test --workspace
    ./scripts/check_gates.sh

fmt:
    cargo fmt --all

# Interactive TUN probe (needs sudo). In another terminal: ping 10.10.0.2
probe:
    cargo build -p veil-cli
    sudo ./target/debug/veil probe --addr 10.10.0.1/24 --peer 10.10.0.2

# Scripted real-interface smoke test (macOS/Linux; Windows: scripts/smoke.ps1). Same as CI.
smoke:
    cargo build -p veil-cli
    sudo ./scripts/smoke.sh target/debug/veil

# Root-only tests (#[ignore]d in `cargo test`): builds as the user, runs the binary with sudo.
test-root:
    #!/usr/bin/env bash
    set -euo pipefail
    bin=$(cargo test -p veil-dataplane --lib --no-run --message-format=json 2>/dev/null \
        | grep -o '"executable":"[^"]*"' | head -1 | cut -d'"' -f4)
    sudo "$bin" --ignored
