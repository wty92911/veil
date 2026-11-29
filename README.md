# veil

QUIC-based layer-3 tunnel (mTLS + unreliable datagrams) for macOS, Windows and Linux.

| platform | interface | run as | verified by |
| --- | --- | --- | --- |
| macOS | `utun` | `sudo` / LaunchDaemon (`deploy/*.plist`) | local + CI smoke |
| Windows | Wintun (`wintun.dll`) | Administrator / Windows service (`veil service`) | CI smoke |
| Linux | `/dev/net/tun` | `sudo` / `CAP_NET_ADMIN` | CI smoke |
Design: [`DESIGN.md`](DESIGN.md) · contributor/AI rules: [`AGENTS.md`](AGENTS.md).

## Quick start

```sh
cargo build --release
./target/release/veil keygen --out pki --clients laptop-01      # CA + server + client certs
cp deploy/server.example.toml server.toml                       # edit paths / listen / peers
cp deploy/client.example.toml client.toml                       # edit server address / paths
sudo ./target/release/veil server -c server.toml                # on the server
sudo ./target/release/veil client -c client.toml                # on the client
ping 10.10.0.1                                                  # from the client
```

Copy `pki/ca.crt`, `pki/laptop-01.crt` and `pki/laptop-01.key` to the client and keep the key
owner-only (`chmod 600`; on Windows `veil keygen` sets the ACL, otherwise `veil check` prints the
`icacls` fix). Keep `pki/ca.key` offline. `veil check --role client -c client.toml` validates a
config and its keys without starting anything.

### Windows

1. Download Wintun from <https://www.wintun.net> and put `wintun.dll` (amd64) next to `veil.exe`
   (or set `[interface] wintun_dll = 'C:\path\wintun.dll'`).
2. From an elevated PowerShell:

```powershell
.\veil.exe service install --role client -c C:\ProgramData\veil\client.toml   # validates, installs, starts
Get-Content C:\ProgramData\veil\veil-client.log -Wait                       # logs
.\veil.exe service uninstall --role client                                    # graceful stop + remove
```

Foreground mode (`veil client -c …` in an elevated console, Ctrl-C to stop) works too.

## Dashboard

Add an `[admin]` section to `server.toml` and open it in a browser:

```toml
[admin]
listen = "0.0.0.0:8080"                 # LAN: token required; "127.0.0.1:8080" works without
token  = "<output of openssl rand -hex 24>"
```

It shows every device (online state, tunnel IP, platform, endpoint, latency, live rate and
traffic) and lets you rename a device, change its tunnel IP (it reconnects onto the new
address), add or remove devices. Edits are written back to `[[peers]]` in `server.toml`,
keeping your comments. A new device still needs a certificate from the same CA:

```sh
veil keygen --add --out pki --clients macbook   # uses pki/ca.crt + pki/ca.key
```

The dashboard speaks plain HTTP: use it on a trusted LAN or through the tunnel
(`http://10.10.0.1:8080`).

## Verify

| command | needs root | what it proves |
| --- | --- | --- |
| `just gate` | no | fmt, clippy (pedantic, no panics), all tests incl. loopback end-to-end tunnel, custom gates |
| `just test-root` | yes | TUN creation and teardown |
| `just smoke` (Windows: `scripts/smoke.ps1 -Wintun …`) | yes | real TUN ping via probe; server + client handshake, keepalive, graceful shutdown, no leftovers |
| `just probe` then `ping 10.10.0.2` | yes | interactive version of the probe check |

CI runs the gate and the smoke tests on macOS, Windows and Linux for every PR, and uploads
release builds as artifacts (`veil-<target>`; the Windows one bundles the pinned `wintun.dll`):
`gh run download <run-id> -n veil-x86_64-pc-windows-msvc`.

## Layout

```text
crates/proto      wire formats, control messages, config schema (no IO)
crates/dataplane  PacketDevice trait, cross-platform TunDevice, in-memory device, IP helpers
crates/transport  QUIC endpoints, mTLS, datagram tunnel, control stream, keygen, backoff
crates/node       engine: routing, sessions, keepalive, reconnect, probe, live peer table
crates/admin      dashboard: JSON admin API, embedded web UI, config write-back
crates/cli        `veil` binary: keygen / check / server / client / probe / service (Windows)
```
