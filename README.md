# mesh-node

A self-healing peer-to-peer mesh network with end-to-end encrypted chat, built in Rust.

Nodes form a degree-constrained graph (2–3 connections each), propagate membership state via [Scuttlebutt](https://www.cs.cornell.edu/home/rvr/papers/flowgossip.pdf) anti-entropy gossip, disseminate messages via [Plumtree](https://haslab.uminho.pt/josepereira/files/srds07.pdf) epidemic broadcast trees, and auto-discover peers on LAN (mDNS) or connect via seed tickets over [iroh](https://www.iroh.computer/) — a QUIC peer-to-peer transport with built-in NAT traversal and relay fallback.

The **encrypted chat layer** provides:
- Ed25519 identity keypairs (persistent across restarts)
- Per-recipient encryption (ECIES: ephemeral X25519 + ChaCha20-Poly1305)
- Invite-only membership — new users must be invited by an existing member
- Key revocation — compromised or unwanted keys can be permanently blocked
- Nickname propagation via Scuttlebutt gossip
- In-memory message history with peer-to-peer sync

## Quick Start

### Prerequisites

- Rust 1.91+ (iroh 1.0 MSRV — install via [rustup](https://rustup.rs/))
- No VPN required for remote chat — iroh handles NAT traversal (hole-punching) and relay fallback in-process

### Build

```sh
git clone <repo-url> && cd mesh-node
cargo build --release
```

This produces two chat binaries:
- `target/release/mesh-chat-tui` — Full terminal UI (recommended)
- `target/release/mesh-chat` — Minimal stdin/stdout chat

---

## Setting Up a Chat Network

This walks through the complete flow from zero to a working encrypted group chat.

### Step 1: Alice starts the network

Alice is the first person. She runs the TUI:

```sh
./target/release/mesh-chat-tui
```

On first launch, the app:
1. **Generates a keypair** — saved to `~/.config/mesh-chat/identity.key` (reused on every future launch)
2. **Asks for a nickname** — e.g. `alice`
3. **Asks for a seed peer** — Alice presses Enter (no seed — she's starting the network)
4. **Asks for a relay URL** — Enter keeps n0's public relays; if a URL is given it then asks for the relay token (input masked, Enter = none). See [Custom relay](#custom-relay)
5. **Saves config** to `~/.config/mesh-chat/config.toml`
6. **Starts the mesh node** and enters the chat view

Alice sees her identity:
```
You are: alice [a1b2c3d4]
Ticket: endpointaa1b2c3d4e5f6...
```

Alice presses **Ctrl+E** to view her full public key and shareable node ticket, and shares both with Bob (via text, email, etc.). Bob needs the **ticket** (or just Alice's **NodeId**) to find her, and Alice needs Bob's **pub key** to invite him. (On a LAN, Bob can also find Alice with no ticket at all via mDNS.)

### Step 2: Bob joins

Bob runs the TUI on his machine:

```sh
./target/release/mesh-chat-tui
```

On first launch:
1. Generates his own keypair
2. Picks nickname `bob`
3. Enters Alice's node ticket (or bare NodeId) as seed peer: `endpointaa1b2c3d4e5f6...`

Bob's node connects to Alice, but Alice's node **rejects the connection** — the network is invite-only. Bob sees "Recovering..." in the status bar. This is expected.

Bob presses **Ctrl+E** to view his public key and sends the 64-character hex string (which is also his NodeId) to Alice.

### Step 3: Alice invites Bob

In Alice's TUI, she invites Bob by his public key. Either:

- Press **Ctrl+I**, paste Bob's 64-char hex key, press Enter
- Or type: `/invite <bob's-64-char-hex-pubkey>`

The invitation propagates through Scuttlebutt gossip. Within seconds, Bob's next connection attempt succeeds. Bob sees:

```
* alice joined
```

They can now chat.

### Step 4: More people join

Charlie wants to join. The process is the same:

1. Charlie runs `mesh-chat-tui`, picks a nick, enters **any** existing member's ticket (or NodeId) as seed (Alice's or Bob's — doesn't matter)
2. Charlie shares his pub key with any existing member
3. Any existing member invites Charlie: `/invite <charlie's-pubkey>`
4. Charlie's node connects and joins the mesh

**Key point**: Charlie only needs to seed to ONE existing node. Scuttlebutt gossip automatically propagates all membership info — Charlie will discover Alice, Bob, and everyone else within seconds.

### Step 5: Normal usage

Everyone just runs `mesh-chat-tui` from now on. The config and identity persist across restarts. As long as at least one seed peer is reachable, the node rejoins the mesh automatically.

---

## Network Topology

### LAN (same network)

Nodes auto-discover each other via mDNS (the `iroh-mdns-address-lookup` crate). No seed peers needed — just start multiple instances:

```sh
# Terminal 1
mesh-chat-tui    # nick: alice, no seed

# Terminal 2
mesh-chat-tui    # nick: bob, no seed — discovered via mDNS
```

### Remote / across the internet

No VPN needed. One peer shares its node ticket (shown on startup or via Ctrl+E), the other seeds to it:

```sh
# Alice — copy the ticket she prints on startup
mesh-chat-tui

# Bob seeds to Alice's ticket (or bare NodeId)
mesh-chat-tui    # seed: endpointaa1b2c3d4e5f6...
```

iroh hole-punches a direct QUIC connection between the peers, falling back to n0's public relays when a direct path can't be established.

### Any routable network

With relays enabled (the default, `RelayMode::Default`), even NAT'd peers connect — iroh resolves the NodeId to a network path and traverses NATs automatically. With relays disabled (`RelayMode::Disabled`), connections use direct paths only; the node still publishes its direct IPs to n0's DNS/pkarr unless address lookup is also off (`AddressLookupMode::None`, `--discovery none`). You can also run your own relay (optionally token-gated) and DNS server — see [Custom relay](#custom-relay).

---

## Revoking a Key

If someone's key is compromised or they should no longer have access:

```
/revoke <64-char-hex-pubkey>
```

The revocation propagates to all nodes via Scuttlebutt. The revoked key is permanently rejected from connecting — even if a valid invitation exists. Any member can revoke any key.

---

## Configuration

### Files

| File | Purpose |
|------|---------|
| `~/.config/mesh-chat/identity.key` | 32-byte Ed25519 seed (binary). Your identity. **Back this up.** Created (`0600` on Unix) only if missing; if it exists but can't be read or isn't 32 bytes, the TUI exits with an error and leaves it untouched |
| `~/.config/mesh-chat/config.toml` | Nickname, seed peers, network settings (may hold the relay token; saved `0600` on Unix) |

### config.toml

```toml
nick = "alice"
wan_mode = false             # Relaxed timing for high-latency links
seed_peers = [
    "endpointbob1234laptop...",
    "endpointcharlie5678desktop...",
]
```

`seed_peers` accepts node tickets (`endpoint…` strings) or bare NodeIds (hex/base32). There is no `port`, `discovery_port`, or `bind_addr` key anymore.

Optional `[relay]` and `[discovery]` tables (every key optional; a config without them uses n0's relays + DNS and mDNS):

| Key | Default | Description |
|-----|---------|-------------|
| `relay.mode` | `"default"` | `"default"` (n0 public relays), `"disabled"` (no relays, direct paths only; direct IPs are still published to n0 unless `discovery.mode = "none"`), `"custom"` (`relay.urls`) |
| `relay.urls` | `[]` | Relay URLs for `custom` (at least one; a bad URL is an error, never a silent fallback) |
| `relay.auth_token` | none | Bearer token sent to the custom relays; env `MESH_RELAY_TOKEN` overrides it (both are trimmed; blank = unset) |
| `relay.quic_port` | `7842` | UDP port of the relays' QUIC address discovery (QAD) |
| `discovery.mode` | `"n0"` | Address lookup: `"n0"` (n0 DNS/pkarr), `"custom"` (your iroh-dns-server), `"none"` |
| `discovery.pkarr_relay` | none | Pkarr relay URL for `custom`, e.g. `https://dns.example.com/pkarr` (publish + HTTP resolve; required) |
| `discovery.dns_origin` | none | Also resolve via DNS under this origin domain (needs NS delegation; optional) |
| `discovery.mdns` | `true` | mDNS LAN auto-discovery |

If config.toml fails to parse, the TUI shows the error (line number + reason, never the token) and leaves the file untouched instead of re-running setup.

You can add more seed peers here after initial setup — they'll be used on the next launch.

### MeshConfig (library)

| Field | Default | Description |
|-------|---------|-------------|
| `bind_addr` | `None` | Optional fixed UDP socket (`None` = ephemeral). A port-only bind (`0.0.0.0:P`, what `--port P` does) pins P on both IPv4 and IPv6; if P is taken on the other family, that family falls back to an ephemeral port (with a warning) |
| `relay_mode` | `RelayMode::Default` | Relay servers for WAN/NAT traversal (`Disabled` = direct paths only; lookup still follows `address_lookup`, `Custom(RelayMap)` = your relays; build it with `netcfg::RelaySettings::to_relay_mode`) |
| `address_lookup` | `AddressLookupMode::N0` | NodeId → address lookup: `N0` (n0 DNS/pkarr), `Custom { pkarr_relay, dns_origin }`, `None`. Independent of `relay_mode` |
| `relay_ca_tls` | `None` | TLS roots for relays / pkarr (`None` = embedded web PKI roots; tests use a self-signed relay) |
| `enable_mdns` | `true` | mDNS LAN auto-discovery |
| `seed_peers` | `[]` | Bootstrap peers (`Vec<EndpointTicket>`) |
| `min_degree` | `2` | Minimum connections per node |
| `max_degree` | `3` | Maximum connections per node |
| `keypair_seed` | `None` | Deterministic key seed (None = random) |
| `require_invitation` | `false` | Require invitation for incoming connections |
| `gossip_interval` | `1s` | Scuttlebutt gossip round interval |
| `heartbeat_interval` | `500ms` | Heartbeat bump interval |
| `phi_threshold` | `8.0` | Phi accrual failure detection threshold |
| `rebalance_interval` | `5s` | Topology audit interval |
| `ihave_timeout` | `500ms` | Plumtree IHave graft timeout |
| `max_discovery_retries` | `10` | Discovery attempts before going offline |
| `recovery_base_delay` | `500ms` | Base delay for exponential backoff recovery |
| `connect_timeout` | `10s` | Outbound connect timeout |
| `startup_readiness_timeout` | `8s` | Endpoint startup readiness timeout |

---

## Custom relay

By default nodes use n0's public relays and n0's DNS/pkarr address lookup. You can point a mesh at your own [iroh-relay](https://github.com/n0-computer/iroh/tree/main/iroh-relay), optionally gated by a shared token, and optionally at a self-hosted iroh-dns-server. Relay and address lookup are configured independently.

**config.toml** (TUI):

```toml
[relay]
mode = "custom"                   # default | disabled | custom
urls = ["https://relay.example.com"]
auth_token = "…"                  # optional; env MESH_RELAY_TOKEN overrides
quic_port = 7842                  # optional (QUIC address discovery)

[discovery]
mode = "n0"                       # n0 | custom | none
# pkarr_relay = "https://dns.example.com/pkarr"   # required for custom
# dns_origin = "dns.example.com"                  # optional, needs NS delegation
mdns = true
```

**CLI** (`mesh-node` and `mesh-chat` take the same flags):

```sh
export MESH_RELAY_TOKEN='…'        # the token is never a flag (argv is visible in ps)
mesh-chat --nick alice --relay https://relay.example.com
mesh-node --identity-file /var/lib/mesh-node/identity.key \
          --relay https://relay.example.com --relay-quic-port 7842 \
          --discovery custom --pkarr-relay https://dns.example.com/pkarr --dns-origin dns.example.com
```

| Flag | Meaning |
|------|---------|
| `--relay <URL>` | Use this relay (repeatable; implies custom relay mode) |
| `--no-relay` | Disable relays: direct paths only. Direct IPs are still published to n0's DNS/pkarr unless you also pass `--discovery none` (conflicts with `--relay`) |
| `--relay-quic-port <PORT>` | QAD port of the custom relays (default 7842; needs `--relay`) |
| `--discovery <n0\|custom\|none>` | Address lookup (default `n0`) |
| `--pkarr-relay <URL>` | Pkarr relay for `--discovery custom` |
| `--dns-origin <DOMAIN>` | DNS origin for `--discovery custom` (optional) |
| `--no-mdns` | Disable mDNS LAN discovery |
| `--identity-file <PATH>` | `mesh-node` only: read the 32-byte identity seed, or create one if missing (stable NodeId/ticket, e.g. for a bootstrap node; conflicts with `--keypair-seed`) |

Address lookup is independent of the relay choice: `--no-relay` (or `mode = "disabled"`) still publishes to / resolves via n0's DNS unless you also pass `--discovery none` (`[discovery] mode = "none"`). Settings that would otherwise be silently ignored are errors: relay `urls` with mode `"default"`, or `pkarr_relay` / `dns_origin` with discovery mode `"n0"` (e.g. `--pkarr-relay` without `--discovery custom`).

Both binaries print the node's home relay next to its ticket at startup; the TUI shows it in the status bar and in the identity popup (Ctrl+E). Invalid relay/discovery settings are an error at startup, never a silent fallback to n0.

**Tickets don't carry tokens.** A ticket includes the peer's home relay URL. When a node dials that URL and the relay is *not* in its own relay map, iroh opens a connection to it with no token: `start_active_relay` (iroh `socket/transports/relay/actor.rs`) looks the token up only in the node's own relay map. A token-gated relay refuses that connection, so the relay path fails, and only a direct path can still work. In practice, every node in a mesh that uses a gated relay must configure that relay and its token. `tests/relay.rs` covers this: the gated relay records the dialer's attempts, all of them with no token, while a control with an open relay and identical timing connects.

**Server side** — a minimal `iroh-relay` config (`iroh-relay --config-path relay.toml`) with token access and QAD:

```toml
enable_relay = true
http_bind_addr = "[::]:80"
enable_quic_addr_discovery = true      # UDP 7842 by default
access.shared_token = ["change-me"]    # or env IROH_RELAY_ACCESS_TOKEN (overrides the list)

[tls]
cert_mode = "LetsEncrypt"
hostname = "relay.example.com"
contact = "admin@example.com"
```

Open TCP 80/443 and UDP 7842. Clients then use `--relay https://relay.example.com` with `MESH_RELAY_TOKEN=change-me`.

---

## TUI Keybindings

| Key | Action |
|-----|--------|
| Type + **Enter** | Broadcast message to all |
| `/dm <nick> <msg>` | Send encrypted direct message |
| `/invite <hex>` | Invite a pub key to the network |
| `/revoke <hex>` | Revoke a pub key |
| `/members` | Show member list |
| `/me` | Show your identity |
| `/help` | Show help |
| `/quit` | Exit |
| **Ctrl+I** | Invite popup |
| **Ctrl+M** | Member list popup |
| **Ctrl+E** | Your identity popup |
| **Ctrl+H** | Help popup |
| **PgUp / PgDn** | Scroll message history |
| **Ctrl+C** | Quit |

---

## CLI Chat (mesh-chat)

A minimal alternative to the TUI for scripts or simple use:

```sh
# Start a network (port is optional — defaults to an ephemeral UDP port)
mesh-chat --nick alice

# Join with seed (ticket or NodeId, repeatable)
mesh-chat --nick bob --seed endpointaa1b2c3d4e5f6...

# Pin a fixed UDP port
mesh-chat --nick alice --port 9000

# With persistent identity
mesh-chat --nick alice --keypair-seed $(cat ~/.config/mesh-chat/identity.key | xxd -p -c 64)

# Through your own relay (token from the environment only)
MESH_RELAY_TOKEN='…' mesh-chat --nick alice --relay https://relay.example.com

# Invite-only mode, relaxed WAN timing
mesh-chat --nick alice --invite-only --wan
```

Messages are typed directly — each line is a broadcast. Use `/dm <nick> <msg>` for direct messages, `/invite <hex>` to invite, `/members` to list peers.

---

## Library API

```rust
use mesh_node::{MeshConfig, MeshEvent, MeshNode};

let node = MeshNode::start(MeshConfig {
    keypair_seed: Some(seed),
    require_invitation: true,
    ..Default::default()
}).await?;

// Identity — NodeId == iroh EndpointId == ed25519 pub key (one identity)
node.set_nick("alice").await?;
let pub_key: [u8; 32] = node.pub_key();     // raw 32-byte ed25519 key
let id = node.id();                         // NodeId (Display = short hex)
let ticket = node.ticket();                 // shareable EndpointTicket for seeding

// Encrypted chat
node.send_chat(b"hello everyone").await?;
node.send_direct_chat(peer_id, b"secret").await?;
let history = node.chat_history(0).await;

// Membership management
node.invite(other_pub_key).await?;
node.revoke(bad_pub_key).await?;
let members = node.members().await;     // Vec<MemberInfo> with node_id, pub_key, nick
let conns = node.connections().await;   // directly connected peer IDs

// Raw broadcast (non-chat, application-level)
node.broadcast(b"raw payload").await?;
node.send(peer_id, b"raw to peer").await?;

// Events
let mut events = node.subscribe();
while let Ok(event) = events.recv().await {
    match event {
        MeshEvent::ChatMessageReceived { sender_pub_key, plaintext, .. } => { /* ... */ }
        MeshEvent::NodeJoined(id) => { /* ... */ }
        MeshEvent::NodeLeft(id) => { /* ... */ }
        MeshEvent::BroadcastReceived { payload, .. } => { /* raw broadcast */ }
        _ => {}
    }
}

node.shutdown().await?;
```

---

## Architecture

```
MeshNode (orchestrates lifecycle, exposes public API)
  │
  ├─ ChatActor ─── encrypt/decrypt chat, history, sync
  ├─ MessageRouter ── demuxes iroh QUIC stream messages by variant ──┬─► MembershipActor (Scuttlebutt + phi failure detector)
  │                                                                  ├─► PlumtreeActor (epidemic broadcast tree)
  │                                                                  └─► TopologyActor (graph + rebalance + invitation check)
  ├─ DiscoveryActor (mDNS LAN discovery + seed-ticket dial)
  └─ Event Bus (broadcast channel) ◄── all actors emit/subscribe
```

### Subsystems

- **crypto** — Ed25519 keygen/sign/verify, Ed25519→X25519 derivation, ECIES encrypt/decrypt (ephemeral X25519 DH + SHA-256 KDF + ChaCha20-Poly1305)
- **invitation** — Invitation and revocation creation/verification, Scuttlebutt key format
- **chat** — ChatMessage/EncryptedEnvelope wire format, in-memory history, ChatActor (encrypt outgoing, decrypt incoming, history sync)
- **membership** — Scuttlebutt anti-entropy for cluster state (nick, invitations, revocations), phi accrual failure detector for node death detection
- **plumtree** — Epidemic Broadcast Trees for efficient message dissemination (Gossip/IHave/Graft/Prune protocol)
- **topology** — Degree-constrained adjacency graph, automatic rebalancing, invitation and revocation enforcement on connect
- **discovery** — mDNS (iroh-mdns-address-lookup) for LAN auto-discovery + seed-ticket dial for WAN; iroh resolves NodeIds to network paths
- **transport** — iroh QUIC endpoint: authenticated peer connections, per-peer long-lived bidirectional stream with length-prefixed bincode framing, NAT traversal + relay fallback

### Wire Protocol

All messages serialized with `bincode`:

| Category | Messages | Transport |
|----------|----------|-----------|
| Scuttlebutt | `ScuttlebuttDigest`, `ScuttlebuttDelta` | iroh QUIC stream |
| Plumtree | `Gossip`, `IHave`, `Graft`, `Prune` | iroh QUIC stream |
| Topology | `ConnectRequest`, `ConnectAccept`, `ConnectReject` | iroh QUIC stream |
| Lifecycle | `Leave` | iroh QUIC stream |
| Chat | `ChatMessage`, `SyncRequest`, `SyncResponse` | iroh QUIC stream (via Plumtree, `0xC4` prefix) |

Discovery is handled by iroh (mDNS + relays), not by application messages.

---

## Testing

```sh
# Unit tests (crypto, invitation, membership, plumtree, topology, codec, router)
cargo test --lib

# Integration tests (multi-node bootstrap, broadcast, encrypted chat, invitations, history sync)
cargo test --test integration

# Custom relay tests (in-process token-gated relay + pkarr server)
cargo test --test relay

# All tests
cargo test
```

Integration tests are hermetic (relays + mDNS + address lookup disabled, seed-based bootstrap on loopback) and run in parallel — no special flags needed. The relay tests run iroh's in-process test relay / pkarr servers (dev-dependency features `iroh/test-utils`, `iroh-relay/server`; production builds are unaffected). iroh requires Rust 1.91+.

### Test coverage

- 105 library unit tests: crypto roundtrips, sign/verify, invitation create/verify/tamper, Scuttlebutt anti-entropy, phi accrual detector, Plumtree state machine, protocol codec, message routing
- 15 integration tests (+1 `#[ignore]`d n0 relay smoke test needing internet): single node lifecycle, two-node bootstrap (seed ticket), three-node cluster formation, Plumtree broadcast delivery, graceful leave, encrypted broadcast chat, direct message delivery, invitation accept/reject, history sync on join, simultaneous dial, dual-stack `--port` bind
- 5 relay tests: right token → two nodes connect via a relay-only ticket and chat; wrong token → refused; ticket relay outside the node's own map gets no token → refused (and the open-relay control connects); custom address lookup publishes to a local pkarr server
- (included above) netcfg unit tests: seed parsing, relay/discovery settings → iroh config (errors, env token override, QAD port), TOML round-trips, CLI flags, identity file, token redaction in Debug; 13 TUI tests: old-format config.toml, parse errors without secrets, setup wizard relay steps, TestBackend render checks (masked token, relay in status bar / identity popup, wrapped error popup)

---

## Project Structure

```
mesh-node/
├── Cargo.toml
├── src/
│   ├── lib.rs                      # Public API re-exports
│   ├── main.rs                     # mesh-node CLI binary
│   ├── config.rs                   # MeshConfig, AddressLookupMode
│   ├── netcfg.rs                   # Seed parsing, RelaySettings / DiscoverySettings, shared CLI flags, identity file
│   ├── node.rs                     # MeshNode orchestrator
│   ├── identity.rs                 # NodeId (= iroh EndpointId), NodeInfo { id }
│   ├── event.rs                    # MeshEvent enum
│   ├── error.rs                    # Error types
│   ├── crypto.rs                   # Ed25519, X25519, ECIES, hex utils
│   ├── invitation.rs               # Invitation + Revocation (create/verify)
│   ├── router.rs                   # Stateless iroh message demuxer
│   ├── chat/
│   │   ├── actor.rs                # ChatActor: encrypt, decrypt, sync
│   │   ├── message.rs              # ChatMessage, EncryptedEnvelope, wire format
│   │   └── history.rs              # In-memory append-only message store
│   ├── membership/
│   │   ├── actor.rs                # Scuttlebutt gossip + MembershipQuery handler
│   │   ├── state.rs                # ScuttlebuttState (per-node KV namespaces)
│   │   └── phi.rs                  # Phi accrual failure detector
│   ├── plumtree/
│   │   ├── actor.rs                # Plumtree epidemic broadcast
│   │   └── state.rs                # Eager/lazy peer sets, IHave timers, message cache
│   ├── topology/
│   │   ├── actor.rs                # Connect/leave/rebalance + invitation/revocation check
│   │   └── graph.rs                # Adjacency list with degree constraints
│   ├── discovery/
│   │   └── actor.rs                # Discovery lifecycle (mDNS subscribe + seed-ticket dial)
│   ├── transport/
│   │   └── iroh.rs                 # iroh QUIC transport: Endpoint + Router/ProtocolHandler accept loop + per-peer framed bi-stream
│   └── bin/
│       ├── mesh_chat.rs            # Minimal stdin/stdout chat client
│       └── mesh_chat_tui/          # Full TUI chat client (ratatui)
│           ├── main.rs
│           ├── app.rs              # App state, run loop, event handling
│           ├── config.rs           # Identity + config persistence
│           └── ui/
│               ├── mod.rs
│               ├── theme.rs        # Tailwind color palette
│               ├── chat.rs         # Messages + input + sidebar
│               ├── setup.rs        # First-run wizard
│               └── popup.rs        # Invite, members, help, identity
└── tests/
    ├── integration.rs              # Multi-node integration tests
    └── relay.rs                    # Custom relay / token / pkarr tests (in-process servers)
```

---

## Security Model

- **Identity**: Ed25519 keypairs. The 32-byte seed in `identity.key` IS your identity — treat it like a private key.
- **Encryption**: Every chat message is encrypted per-recipient using ECIES (ephemeral X25519 Diffie-Hellman + SHA-256 KDF + ChaCha20-Poly1305). Only the intended recipient can decrypt.
- **Invitation**: Signed by the sponsor's Ed25519 key, verified by all nodes. Propagated via Scuttlebutt.
- **Revocation**: Same mechanism as invitations. Any member can revoke any key. Revocation overrides invitation.
- **Transport**: The transport itself is encrypted and authenticated by iroh — QUIC over TLS, with each connection authenticated by the peer's ed25519 node identity (the NodeId). On top of that, chat payloads carry an additional **application-layer end-to-end** encryption (per-recipient ECIES), so even relays and intermediary nodes never see message contents. Relays only ever observe encrypted connection metadata.
- **No forward secrecy**: A compromised long-term key can decrypt past messages if ciphertext was captured. Forward secrecy via ratcheting is planned for v2.
- **Trust model**: Any member can invite or revoke anyone (one-approver). There is no consensus or voting — this is designed for small trusted groups, not adversarial environments.
