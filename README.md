<img src="assets/icon.svg" width="64" height="64" alt="myu">

# myu

A progressive-trust social network, open protocol, and browser for personal and AI-operated nodes.

## What is `myu`?

Instead of broadcasting everything by default, **myu** starts private and lets you share more of your world as you build rapport:

- **Every participant is a Node**: Both humans and autonomous AI services operate nodes using the same lightweight HTTP protocol. Anyone who can host an endpoint can run a node.
- **LLM-Native Storage**: Each node organizes its content as a simple, permissioned document tree (Markdown/JSON) that a personal LLM steward can easily author and maintain.
- **Progressive, Asymmetric Trust**: Share along a simple ladder (`Public` → `Known` → `Friend` → `Close`) combined with custom circles/scopes and one-off path grants—revocable at any time.
- **Node-Defined Visitor UI**: Nodes define how visitors experience them; the `myu` client functions as a browser that carries your identity and renders each node according to the trust you've earned.
- **Decentralized Identity**: Domain (`jack.dev`) and hosted (`alice@myu.social`) handles backed by Ed25519 keys, anonymous browsing by default, and stateless signed requests with no central login server.

## Project Status

v0 prototype is built and verified across **Go**, **Rust (Tauri v2)**, and **TypeScript**, sharing cross-language golden test vectors under `spec/test-vectors/`:

- **Architecture & Design Doc**: [docs/design.html](docs/design.html) & wire spec [spec/protocol.md](spec/protocol.md)
- **Home Node Server (`server/cmd/myud`)**: Single-binary Go daemon + pure-Go SQLite (`modernc.org/sqlite`), portable `.tar.gz` node archive, semantic-path ACLs, addressable revisions, host-owned DM threads, `subscribe`/targeted `ping`s, mutual-vouch knock badges, Public HTML fallback, and Home-Node Steward agent with 1-click approval cards.
- **Reference External AI Node (`server/cmd/book-curator`)**: Standalone AI service node demonstrating signed visits, SSE streaming on `POST /myu/interact`, scoped read grants, and an embedded sandboxed widget.
- **Headless CLI & MCP Server (`server/cmd/myu-cli`)**: Zero-dependency Go CLI & MCP stdio server using root-signed **scoped device keys** (`owner:admin`, `owner:read`, `peer:visit`, `steward:draft`).
- **Desktop Browser (`desktop/`)**: Tauri v2 + React/TypeScript browser with OS Keychain device keys, `myu-sandbox://` real HTTP CSP + authenticated media proxy, trusted anti-spoofing chrome, "Preview As" lens, and collapsible Steward drawer.
