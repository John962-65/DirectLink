# Embedding DirectLink

DirectDesk can pin the three Apache-2.0 core crates at the same Git revision. For example, its Cargo dependency on the facade is

```toml
directlink-bridge = { git = "https://github.com/John962-65/DirectLink", tag = "core-v0.2.0" }
```

Create one `DirectLinkRuntime::new(profile_directory, sidecar_directory)` per private profile. Clones share the lifecycle lock. Call the async API from a Tokio runtime. The bridge moves blocking I/O off the caller's executor. A separate process using the same profile retains its owner lock.

1. Use `pair_create` with an explicit `Network.signaling` or `pair_join` with a `PairingCode`. An existing member can call `pair_code`. The pairing value grants membership and clears its backing buffer on drop. Use `expose()` only in the invite UI.
2. Call `start`, then subscribe to `subscribe()`. Read the initial snapshot with `borrow_and_update()` and await `changed()`. A slow consumer sees the latest complete peer UUID, link, latency, loss and proxy state snapshot. Use `list_peers` for display names and overlay addresses.
3. `ensure_forward(device_uuid, service)` returns a loopback socket. The owner saves the mapping in the private profile, including a replacement when a TCP or UDP port is busy. All callers share the binding. Repeated acquisition by one session is idempotent. `release_forward` releases that session's claim. The last release removes its rules. A crash or tunnel restart clears live rules and preserves the saved ports. Reacquire after the peer returns.
4. `set_service_exposed` changes the whitelist for new connections. `force_disconnect` restarts the tunnel and disconnects current sessions. `set_ssh_username` accepts a device UUID and an optional login. The standalone desktop SSH launcher reads that preference.
5. `acceleration_status` provides local controller details. `run_diagnostics` returns a redacted report. Pass that same report in an `Arc` to `export_diagnostics` with a new JSON or Markdown path.
6. `stop` joins an owned supervisor or releases an attached session. `leave_network` also removes the profile and its credential, including when an independent daemon owns the profile. The owner renames the profile under lock before shutting down. If the keyring is locked, retry leave after unlocking. A pending journal must finish before the next installation. The owner lock file is reusable.

## Signaling

| Explicit mode | Seed URLs | Client private_mode | Client p2p_only |
| --- | --- | --- | --- |
| `lan` | Empty, authenticated LAN discovery | true | true |
| `community` | Operator-provided public matchmaking nodes | true | true |
| `self-hosted` | Operator's private relay | true | false |

New explicit modes use version 2 invites so the recipient applies the same policy. Version 1 invites are accepted with the original seed semantics. An old profile with seed URLs permits relaying. A profile created with explicit LAN mode omits public STUN and uses an empty initial peer list. The CLI accepts the same mode names with `directlinkd init --signaling`. Use `directlinkd leave` to leave a CLI-owned profile.

## Authentication metadata

Both peers opt in with `enable_auth_metadata(true)`. `auth_metadata(device_uuid)` resolves the current authenticated overlay route and opens a temporary local forward. The receiver reserves TCP 41110 on loopback in Zero-TUN mode or on its overlay address in kernel-TUN mode. Campus discovery can share the listener. The empty user ACL continues to use the zero sentinel for protocols with no enabled endpoint.

HMAC-SHA256 authenticates the network group and binds message type, sender, recipient, timestamp and challenge. Replies echo the challenge. The receiver keeps a bounded replay cache for the full clock-skew window and refuses new entries when full. The version 1 capability reply reports interactive authorization. Per-device identity proof and session grants belong to the DirectDesk M4 authorization flow. A group member possesses the same HMAC key as its peers.

## Windows x64 sidecars

Pass the installation directory containing `easytier-core.exe` and `easytier-cli.exe`. The embedded path checks both file digests against `Binaries::WINDOWS_ZERO_NPCAP_SHA256` before starting. Attaching to an existing owner also checks its binary pair. The pins identify the M0 patched MSVC build from DirectDesk run 48109353352, EasyTier commit `8428a89d2dabc94c97d370ec607c6ca142473626`. A different build needs its own PE audit and reviewed digests. [ADR-002](https://github.com/John962-65/DirectDesk/blob/3976fe1d2787f1a3a81f2cf4d3436a11134e08c4/docs/ADR-002-rustdesk-integration-and-zero-npcap.md)
