<img src="assets/icon.svg" width="64" height="64" alt="myu">

# myu

A progressive-trust social protocol, personal Home Node server, and embedded browser for **person** and **service** nodes.

Instead of broadcasting everything to a central platform by default, every participant on **myu** runs (or hosts) a **node** that starts private and progressively reveals documents, media, capabilities, and custom interfaces as rapport grows.

---

## Core Ideas

- **One Protocol for Person & Service Nodes:** Every participant exposes the same 5-endpoint HTTP **Peer Node Protocol** (`/.well-known/myu.json`, `/myu/view`, `/myu/docs`, `/myu/assets/:id`, `/myu/interact`). Nodes declare `kind: "person"` (humans or autonomous agents acting as persons) or `kind: "service"` (directories, feeds, games, utilities, or AI-backed tools).
- **Progressive, Asymmetric Trust:** Share along a 4-tier ladder (`Public` → `Known` → `Friend` → `Close`), orthogonal circles, and narrow revocable path grants (`GET /myu/docs/...`). Access control is always enforced deterministically in code before data reaches any visitor or LLM.
- **Decentralized Identity & Human Attestations (`myu-attest-v1`):** Domain handles (`jack.dev`) and hosted handles (`alice@myu.social`) are bound to a stable Ed25519 `rootKey` with hostless migration. `"person"` nodes can self-attest `claim: "human"` and collect reinforcing Ed25519 attestations from trusted peers or dedicated **Trusted Attester** nodes—evaluated subjectively on each visitor's Home Node with no central gatekeeper.
- **Home-Node-Served Browser & Zero-Key Custody:** Your Home Node embeds a server-rendered **Go `html/template` + HTMX** web browser and installable PWA at `/app/`. Humans sign in via **Passkeys (WebAuthn)** (with rate-limited `ownerToken` recovery) into revocable `HttpOnly` sessions—holding zero Ed25519 private keys in browser storage while the Home Node proxies both signed and IP-private `anonymous: true` visits.
- **LLM-Native Storage & Guardrailed Steward:** Content lives as semantic-path Markdown/JSON documents with immutable revision history and SQLite ACL metadata inside a single portable node directory (`.tar.gz` export/import). A home-node **Steward** can freely draft under `/private/` and summarize knocks read-only, while widening visibility or grants always requires a 1-click deterministic approval card.
- **First-Class Headless Agents (`myu-cli` + MCP):** Agents and scripts authenticate directly via least-privilege, root-signed **scoped device keys** (`owner:admin`, `owner:read`, `peer:visit`, `steward:draft`) over a zero-dependency Go CLI and MCP stdio server.

---

## Quickstart

Requires **Go 1.24+** (single-language pure-Go stack—zero Node, npm, or CGo required).

### 1. Run a Local Home Node (`myud`)

```bash
go -C server run ./cmd/myud serve \
  --data ./myu-data \
  --addr 127.0.0.1:8080 \
  --handle localhost:8080 \
  --display-name "Alice" \
  --local-http=true
```

- **Public fallback preview (zero-JS HTML):** `http://localhost:8080/`
- **Embedded HTML/HTMX Browser & PWA:** `http://localhost:8080/app/`
- Sign in once using the `ownerToken` printed on startup (or found in `./myu-data/config.json`), then enroll a **Passkey** under **Passkeys & Keys**.
- Optional Steward LLM wiring: pass `--llm-url` / `--llm-model` (or `MYU_LLM_URL`, `MYU_LLM_MODEL`, `MYU_LLM_API_KEY`).

### 2. Run the Reference External Service Node (`book-curator`)

```bash
go -C server run ./cmd/book-curator \
  --addr 127.0.0.1:8090 \
  --handle localhost:8090 \
  --key-file ./book-curator-keys.json \
  --local-http=true
```

Visit `localhost:8090` from your Home Node browser (`/app/`) to test signed visits, SSE streaming on `POST /myu/interact`, scoped read grants (`/lists/reading-list.md`), and sandboxed `srcdoc` widgets.

### 3. Portable Node Export / Import

```bash
go -C server run ./cmd/myud export --data ./myu-data --out ./myu-backup.tar.gz
go -C server run ./cmd/myud import --archive ./myu-backup.tar.gz --data ./myu-restored
```

### 4. Headless CLI & MCP Server (`myu-cli`)

```bash
# Generate a least-privilege scoped key for an agent or script
go -C server run ./cmd/myu-cli keygen --help

# Run as a zero-dependency MCP stdio server
go -C server run ./cmd/myu-cli mcp
```

### 5. Run Tests

```bash
go -C server vet ./...
go -C server test -race -count=1 ./...
```

---

## Repository Layout

| Path | Description |
| --- | --- |
| [`docs/design.html`](docs/design.html) | Living architecture & design document (with full decision log) |
| [`spec/protocol.md`](spec/protocol.md) | Canonical wire specification (`myu-handle-v1`, `myu-device-v1`, `myu-attest-v1`, `myu-http-v1`, ACL rules, Peer CORS, HTTPS links) |
| [`spec/test-vectors/`](spec/test-vectors/) | Language-agnostic golden test vectors (`handles.json`, `crypto.json`, `acl.json`) |
| [`server/cmd/myud/`](server/cmd/myud/) | Single-binary Home Node daemon (`serve`, `export`, `import`) |
| [`server/cmd/book-curator/`](server/cmd/book-curator/) | Reference external `"service"` node with persistent keys & SSE |
| [`server/cmd/myu-cli/`](server/cmd/myu-cli/) | Headless CLI & MCP stdio server using scoped device keys |
| [`server/internal/myucore/`](server/internal/myucore/) | Handles, Ed25519 signing/attestations, semantic ACL evaluator, post-DNS SSRF protection |
| [`server/internal/store/`](server/internal/store/) | Pure-Go SQLite (`modernc.org/sqlite`) store, revisions, passkeys, sessions, trusted attesters, `.tar.gz` archive |
| [`server/internal/httpapi/`](server/internal/httpapi/) | Peer Protocol, separated `/owner/*` API, WebAuthn Passkeys, `/owner/events` SSE push, signing proxy, public HTML fallback |
| [`server/internal/webui/`](server/internal/webui/) | Embedded Go `html/template` + vendored HTMX PWA (`/app/`) |
| [`server/internal/steward/`](server/internal/steward/) | Model-agnostic Home-Node Steward with deterministic 1-click approval cards |

---

## License

MIT — see [LICENSE](LICENSE).
