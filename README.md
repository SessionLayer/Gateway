# SessionLayer Gateway

The platform's Tier-0 data plane: it terminates the outer SSH leg from stock
OpenSSH clients, re-originates the inner leg to the node, records the session,
and enforces the capability set the Control Plane returns. It is the only
component that sees SSH session plaintext.

The outer leg authenticates through a cert, pin, OTP, or OIDC device-flow
ladder; the inner leg verifies the node's host identity against the host CA or
a pinned key, never TOFU. A pushed lock feed can end a session mid-flight: a
deny always fails closed, an allow may fail open. The recorder seals an
asciicast v2 recording to the customer's key, so the platform cannot decrypt
its own recordings.

## Experimental: ProxyJump

`ssh.proxy_jump.enabled` (off by default, and not set by the Helm chart) lets a
client use the Gateway as a jump host, `ssh -J gw.example.com deploy@web-01`,
with the Gateway presenting a host-CA-signed certificate for the node. It is
EXPERIMENTAL in 1.0 and outside the compatibility promise, and the Gateway logs
a warning at startup while it is on. Wildcard DNS and username encoding
(`deploy%web-01@gw.example.com`) are the supported ways to address a node.

While ProxyJump is on:

1. `ssh -L` is unavailable: every `direct-tcpip` request is taken as a jump hop.
2. Jump hops skip per-channel admission.
3. The Control Plane signs a host certificate for any principal an authenticated
   user names, before any authorization.
4. Hops are outside the connection caps, and each gets a fresh
   authentication-attempt budget.
5. Deny and lock enforcement on hops has no test through a real Control Plane.

Clients must trust the host CA with an `@cert-authority` line in
`known_hosts`; the Gateway never falls back to trust on first use.

## Build and test

```bash
cargo build --release -p gateway   # Rust 1.97 (pinned) + protoc; builds target/release/sessionlayer-gateway
cargo nextest run --all-features   # unit + integration tests (Docker for the E2Es)
cargo fmt --check && cargo clippy --all-targets --all-features -- -D warnings
cargo audit -D warnings && cargo deny check
```

## Command line

The binary is `sessionlayer-gateway`. With no subcommand it runs the daemon.

| Invocation | Output |
|---|---|
| `sessionlayer-gateway --config <PATH>` | Runs the daemon with the given JSON config; without `--config`, the path in `SL_GATEWAY_CONFIG` |
| `sessionlayer-gateway --version` | The version, then the component name and both protocol ranges |
| `sessionlayer-gateway --version-json` | The version descriptor as JSON, in the shape of the Control Plane's `GET /v1/version` |
| `sessionlayer-gateway health` | A static JSON self-report (component, version, protocol range, `"status": "ok"`). It does not contact a running Gateway, so it is not a liveness or readiness probe |

```console
$ sessionlayer-gateway --version-json
{
  "component": "SessionLayer Gateway",
  "version": "1.0.0-rc.1",
  "protocols": {
    "controlPlaneGatewayGrpc": {
      "min": "1.1",
      "max": "1.1"
    },
    "agentGatewayWire": {
      "min": "1.0",
      "max": "1.0"
    }
  }
}
```

## Documentation

Installation, the hardened deployment profile, addressing modes, and the
security model live in the
[Documentation repository](https://github.com/SessionLayer/Documentation).
The vendored gRPC contract and its sync workflow are described in
`scripts/vendor-contracts.sh`; deployment assets are under [`deploy/`](deploy/).

## License

GPL-3.0-only. See [`LICENSE`](./LICENSE).
