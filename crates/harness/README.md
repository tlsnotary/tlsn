# TLSNotary Harness

A harness for testing and benchmarking the TLSNotary protocol with both native and browser support.

## Installation

The harness requires the nightly compiler to build the WASM binary. Additionally, `wasm-pack` 0.14.0+
must be installed (for custom profile support):

```bash
cargo install wasm-pack
```

## Getting started

First build the harness.

```sh
./build.sh
```

With the harness built, run the following to see the available commands and options in the harness CLI.

```sh
./bin/runner --help
```

## Network setup

The harness supports two topologies, selected with `--topology` (or the
`HARNESS_TOPOLOGY` environment variable):

- `netns` (default on Linux): uses Linux network namespaces and veth interfaces.
  Requires root privileges to set up the virtual network and supports `tc`
  traffic shaping.
- `loopback` (default on other platforms): runs everything on `127.0.0.1` with
  dynamically allocated ports and requires no setup or root privileges.

  Protocol and app links use pluggable link proxies with distinct bind and
  connect addresses. By default they use in-process TCP forwarders without
  traffic shaping: tests run unshaped with a warning, and benchmarks that
  require shaping are rejected.

For local topologies, `--proxy-backend` selects the link proxy backend:
`forwarder` (default, unshaped in-process forwarding) or `toxiproxy`
(runner-managed `toxiproxy-server` process with traffic shaping). For
`toxiproxy`, the server binary is selected with `--toxiproxy-server` or
`TOXIPROXY_SERVER` (default `toxiproxy-server` on `PATH`).

### Toxiproxy accuracy

The `toxiproxy` proxy backend is intended for local, root-free traffic shaping.
It approximates the `netns`/`tc` backend rather than reproducing it exactly:
Toxiproxy shapes proxied TCP payload bytes, while `tc` shapes full network
packets including protocol headers and kernel ACKs.

On our representative benchmark workloads, Toxiproxy results were on average
within about 5% of the `netns`/`tc` results, with Toxiproxy typically running
slightly faster. That gap depends on packet sizes and traffic patterns, so it
is not a guaranteed bound or a correction factor.

Treat Toxiproxy benchmark results as approximate and useful for relative
comparisons. If you need measurements backed by Linux `tc`, use
`--topology netns`.

Before running tests or benchmarks with the netns topology, first set up the
network.

```sh
sudo ./bin/runner setup
```

This network can be torn down simply by running:

```sh
sudo ./bin/runner clean
```

`set-network` only applies to the persistent `netns` topology. Local topologies
are configured per run by the test/bench flow.

## Tests

See the CLI manual for available testing options.

To add new tests, one can register a test in the [plugin directory](executor/test_plugins).

See existing tests for an example of how to do so.

## Benches

See the CLI manual for available benching options.

To add or modify benchmarks, see the [`bench.toml`](bench.toml) file.

To measure peak heap memory usage per benchmark, pass `--memory-profile` to
`runner bench`. Bare `--memory-profile` profiles both sides; use
`--memory-profile=prover` or `--memory-profile=verifier` to profile a single
side. This runs each benchmark configuration once with a separate
memory-profiled native executor (and the wasm executor for the prover when
using `--target browser`), skips warmup, and records `prover_heap_max_bytes`
and `verifier_heap_max_bytes` in the output CSV. Sample counts from the config
or CLI are ignored in this mode.

## Browser

The harness supports running tests and benches in the browser by setting the `--target browser` flag in the cli.

## Troubleshooting

### Browser harness hangs with no progress

If the harness hangs when using `--target browser`, it is likely a firewall issue. In browser mode, Chrome connects to WebSocket proxies bound to the host's bridge IP. This traffic hits the host's INPUT chain, where firewalls with a default-drop policy silently block it. Native mode is unaffected because it connects directly between namespaces (FORWARD chain).

Fix: allow traffic on the bridge interface before running the harness:

```sh
sudo iptables -I INPUT -i tlsn-br -j ACCEPT
```

Or temporarily stop the firewall:

```sh
# systemd-based (NixOS, Fedora, etc.)
sudo systemctl stop firewall.service

# ufw (Ubuntu, Debian)
sudo ufw disable
```
