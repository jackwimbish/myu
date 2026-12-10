<img src="assets/icon.svg" width="64" height="64" alt="myu">

# myu

A progressive-trust social network, open protocol, and browser for personal and service nodes.

## What is `myu`?

Instead of broadcasting everything by default, **myu** starts private and lets you share more of your world as you build rapport:

- **Every participant is a Node**: Both `"person"` nodes (humans or autonomous agents acting as persons) and `"service"` nodes (utilities, directories, feeds, games, or AI-backed tools) speak the same lightweight HTTP protocol. Anyone who can host an endpoint can run a node.
- **Decentralized Human Attestations (`myu-attest-v1`)**: `"person"` nodes can self-attest `claim: "human"` and reinforce that claim with Ed25519 attestations signed by peers or Trusted Attester service nodes—evaluated subjectively by each visitor's Home Node with no central gatekeeper.
- **LLM-Native Storage**: Each node organizes its content as a simple, permissioned document tree (Markdown/JSON) that a personal LLM steward can easily author and maintain.
- **Progressive, Asymmetric Trust**: Share along a simple ladder (`Public` → `Known` → `Friend` → `Close`) combined with custom circles/scopes and one-off path grants—revocable at any time.
- **Node-Defined Visitor UI**: Nodes define how visitors experience them; the `myu` client functions as a browser that carries your identity and renders each node according to the trust you've earned.
- **Decentralized Identity**: Domain (`jack.dev`) and hosted (`alice@myu.social`) handles backed by Ed25519 keys, anonymous browsing by default, and stateless signed requests with no central login server.

## Project Status

v0 is a **single-language, zero-Node Go codebase** verified against language-agnostic golden test vectors under `spec/test-vectors/`:

- **Architecture & Design Doc**: [docs/design.html](docs/design.html) & wire spec [spec/protocol.md](spec/protocol.md)
- **Home Node Server + Embedded HTML/HTMX Browser (`server/cmd/myud`)**: Single-binary Go daemon + pure-Go SQLite (`modernc.org/sqlite`) serving a server-rendered Go `html/template` + vendored HTMX PWA at `/app/` (plus tiny vanilla JS islands for Passkeys/WebAuthn, live `GET /owner/events` SSE updates, and the sandboxed `srcdoc` widget bridge). Features a portable `.tar.gz` node archive, Passkeys (WebAuthn) + rate-limited `ownerToken` recovery, semantic-path ACLs, addressable revisions, host-owned DM threads, `subscribe`/targeted `ping`s, mutual-vouch knock badges, stateless Peer Protocol CORS, `HttpOnly` browser sessions + Home-Node proxy (`/owner/proxy/*` with signed and `anonymous: true` IP-private modes), zero-JS Public HTTPS fallback (`GET /` + `/open` handoff), and Home-Node Steward agent with 1-click approval cards.
- **Reference External AI Node (`server/cmd/book-curator`)**: Standalone AI service node demonstrating signed visits, SSE streaming on `POST /myu/interact`, scoped read grants, persistent keys, and an embedded sandboxed widget.
- **Headless CLI & MCP Server (`server/cmd/myu-cli`)**: Zero-dependency Go CLI & MCP stdio server using root-signed **scoped device keys** (`owner:admin`, `owner:read`, `peer:visit`, `steward:draft`).
