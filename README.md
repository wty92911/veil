# veil

QUIC-based layer-3 tunnel (mTLS + unreliable datagrams), macOS `utun` first.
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

Copy `pki/ca.crt`, `pki/laptop-01.crt` and `pki/laptop-01.key` (mode 600) to the client.
Keep `pki/ca.key` offline. Run as a service with the LaunchDaemon templates in `deploy/`.

## Verify

| command | needs root | what it proves |
| --- | --- | --- |
| `just gate` | no | fmt, clippy (pedantic, no panics), all tests incl. loopback end-to-end tunnel, custom gates |
| `just test-root` | yes | `utun` creation and teardown |
| `just probe` then `ping 10.10.0.2` | yes | real `utun`, address, route and packet framing |

## Layout

```text
crates/proto      wire formats, control messages, config schema (no IO)
crates/dataplane  PacketDevice trait, macOS utun, in-memory device, IP helpers
crates/transport  QUIC endpoints, mTLS, datagram tunnel, control stream, keygen, backoff
crates/node       engine: routing, sessions, keepalive, reconnect, probe
crates/cli        `veil` binary: keygen / server / client / probe
```
