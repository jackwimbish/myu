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

v0 prototype is built and verified across **Go** and **TypeScript**, sharing cross-language golden test vectors under `spec/test-vectors/`:

- **Architecture & Design Doc**: [docs/design.html](docs/design.html) & wire spec [spec/protocol.md](spec/protocol.md)
- **Home Node Server + Embedded Web Browser (`server/cmd/myud`)**: Single-binary Go daemon + pure-Go SQLite (`modernc.org/sqlite`) embedding the React/TypeScript browser at `/app/`. Features a portable `.tar.gz` node archive, semantic-path ACLs, addressable revisions, host-owned DM threads, `subscribe`/targeted `ping`s, mutual-vouch knock badges, stateless Peer Protocol CORS, `HttpOnly` browser sessions + Home-Node signing proxy (`/owner/proxy/*`), Public HTML fallback (`GET /`), and Home-Node Steward agent with 1-click approval cards.
- **Browser Client Source (`web/`)**: React + TypeScript node browser compiled into `server/internal/webui/dist` (zero install, works on laptop & mobile, anonymous direct CORS browsing + Home-Node-signed identified visits, sandboxed `srcdoc` widgets with 4-method bridge, "Preview As" lens, session & scoped key management, and collapsible Steward drawer).
- **Reference External AI Node (`server/cmd/book-curator`)**: Standalone AI service node demonstrating signed visits, SSE streaming on `POST /myu/interact`, scoped read grants, persistent keys, and an embedded sandboxed widget.
- **Headless CLI & MCP Server (`server/cmd/myu-cli`)**: Zero-dependency Go CLI & MCP stdio server using root-signed **scoped device keys** (`owner:admin`, `owner:read`, `peer:visit`, `steward:draft`).
