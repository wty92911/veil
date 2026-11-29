#!/usr/bin/env bash
# Custom gates that clippy cannot express. See AGENTS.md §5.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MAX_LINES=350
fail=0

err() { echo "GATE FAIL: $*" >&2; fail=1; }

# --- 1. file size: non-test lines (before first #[cfg(test)]) <= MAX_LINES ---
while IFS= read -r -d '' f; do
    n=$(awk '/^[[:space:]]*#\[cfg\(test\)\]/ { exit } { c++ } END { print c+0 }' "$f")
    if (( n > MAX_LINES )); then
        err "${f#"$ROOT"/} has $n non-test lines (max $MAX_LINES)"
    fi
done < <(find "$ROOT/crates" -path '*/src/*' -name '*.rs' -print0)

# --- helpers: list dependency names of the [dependencies] table ---
deps_of() {
    awk '
        /^\[/ { in_deps = ($0 == "[dependencies]") ; next }
        in_deps && /^[A-Za-z0-9_-]+[[:space:]]*(\.workspace)?[[:space:]]*=/ {
            name = $1; sub(/\.workspace.*/, "", name); sub(/=.*/, "", name); print name
        }
    ' "$1"
}

check_forbidden() {
    local crate="$1"; shift
    local manifest="$ROOT/crates/$crate/Cargo.toml"
    local deps; deps="$(deps_of "$manifest")"
    for bad in "$@"; do
        if grep -qx -- "$bad" <<<"$deps"; then
            err "crates/$crate must not depend on '$bad' (layering, AGENTS.md §1)"
        fi
    done
}

# --- 2. layering: cli -> admin -> node -> {transport, dataplane} -> proto ---
WEB="axum serde_json toml_edit veil-admin"
check_forbidden proto     tokio tokio-util quinn rustls tun-rs anyhow $WEB \
                          veil-dataplane veil-transport veil-node
check_forbidden dataplane quinn rustls rcgen anyhow $WEB veil-transport veil-node
check_forbidden transport tun-rs anyhow $WEB veil-dataplane veil-node
check_forbidden node      anyhow clap tun-rs quinn rustls $WEB
# the dashboard only sees the engine's views, never sockets, TLS or devices
check_forbidden admin     anyhow clap tun-rs quinn rustls rcgen veil-transport

# --- 3. every crate inherits workspace lints ---
for manifest in "$ROOT"/crates/*/Cargo.toml; do
    if ! awk '/^\[lints\]/ { l = 1; next } /^\[/ { l = 0 } l && /^workspace[[:space:]]*=[[:space:]]*true/ { ok = 1 } END { exit !ok }' "$manifest"; then
        err "${manifest#"$ROOT"/} is missing '[lints] workspace = true'"
    fi
done

# --- 4. no hand-written unsafe outside dataplane ---
if grep -rn --include='*.rs' -E '\bunsafe\b' "$ROOT/crates" | grep -v '^'"$ROOT"'/crates/dataplane/' ; then
    err "unsafe code is only allowed in crates/dataplane"
fi

# --- 5. platform cfg only in platform boundary modules (AGENTS.md §1) ---
PLATFORM_BOUNDARY='/crates/(dataplane/src/tun/|transport/src/secret_file|cli/src/platform/|cli/src/main\.rs)'
if grep -rnE --include='*.rs' '#!?\[cfg(_attr)?\(.*\b(target_os|windows|unix|target_family)\b' "$ROOT"/crates/*/src \
        | grep -vE "$PLATFORM_BOUNDARY"; then
    err "platform-specific cfg outside the platform boundary modules"
fi

if (( fail )); then
    exit 1
fi
echo "check_gates: all custom gates passed"
