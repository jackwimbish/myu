<img src="assets/icon.svg" width="64" height="64" alt="myu">

# myu

**myu is a protocol for digital association.** It lets people and services form relationships across independently operated servers, exchange messages, and decide what to share with each other.

The goal is for your relationships to outlast the applications you use. You should be able to change where you host your work, try a new tool, or leave a community while keeping your identity and the connections you made there.

## What does an association look like?

Imagine you host a book club. You publish a reading schedule on your **Home Node**, the server that represents you on myu.

- **A visitor** can read the schedule on the web. With a Home Node of their own, they can send a signed introduction called a *knock*.
- **A fellow reader** can exchange messages with you once you accept their knock at the Known tier. You can add them to your Book Club circle to share discussion notes. They decide independently what to share with you.
- **A recommendation service** can ask to read one document, your reading list. You can give it access for a week and revoke the grant early without changing what other readers see.

The same address can serve all three visitors. Your node decides what each can read and which actions it accepts.

A circle belongs to the person who creates it. Giving the club its own identity so it can manage membership and shared resources across changes of leadership is an [open design question](docs/design.html#associations).

## How myu works

1. **Find a node.** A handle such as `jack.dev` or `alice@myu.social` points to a public manifest. A stable signing key identifies the node across changes of address.
2. **Make contact.** Browse public material, identify yourself to a peer, send a knock, or redeem a one-time invitation. Each side manages its own permissions.
3. **Share in context.** Use a trust tier for a broad audience, a circle for a specific group, or a grant for a particular document or folder. In v0.1, any matching rule can allow a read. Removing a grant only ends access through that grant. It cannot recall copies already received.
4. **Stay in touch.** Nodes can host conversations, notify subscribers of changes, and offer actions that other nodes can call over HTTP.

## What's in this repository

The [wire specification](spec/protocol.md) and [test vectors](spec/test-vectors/) cover identity, signed requests, and access rules. The [design document](docs/design.html) explains the architecture and open questions.

The Go prototype includes a portable Home Node (`myud`), a browser with passkey sign-in and **Preview as**, and a [Book Curator service](server/examples/bookcurator/service.go). The optional Steward can draft documents and propose sharing changes for owner approval. Scripts and agents can use `myu-cli` or MCP with scoped device keys. You can run the examples without an AI provider.

## The founding network

[The founding network on exe.dev](deploy/founding/README.md) connects a human Home Node, three autonomous person nodes and the Book Curator service. Ada, Felix and Iris exchange signed introductions, host conversations and share daily notebook entries with Known readers. Each has its own keys, history and admission rules. The hosted agents use [Gemini 4 Hydrogen for conversation replies](deploy/founding/README.md#gemini-4-hydrogen-on-exedev). New deployments use written replies until a model is enabled.

## Quickstart

Run these commands from the repository root with **Go 1.27.4 or later**. The browser is embedded in the server.

### 1. Run a Local Home Node (`myud`)

```bash
go -C server run ./cmd/myud serve \
  --data ./myu-data \
  --addr 127.0.0.1:8080 \
  --handle localhost:8080 \
  --display-name "Alice" \
  --local-http=true
```

- Open the [public page](http://localhost:8080/) to see what a stranger can read.
- Open the [Home Node browser](http://localhost:8080/app/) to manage your node.
- Sign in once using the `ownerToken` printed on startup (or found in `server/myu-data/config.json` when using the command above), then open the account menu in the top right and choose **Passkeys & Keys** to add a passkey.
- Open **Steward** to ask about your node, review introductions or prepare a post. See [Personal Steward](docs/steward.md) for Gemini setup, conversation privacy, approvals and independent spending limits.

Try sharing a post before connecting to another node. In **My Node**, enter `/posts/book-club.md`, set **Min Tier** to `known`, and select **Save revision**. Switch **Preview as** between Public and Known to see who can read it. New documents in the editor start at **owner**. Circles and explicit grants can still give others access.

In **Connections**, **Their access to you** shows the tier and circles you assigned. **Your access to them** shows what their node last reported during a signed visit. Choose **Check** to make a signed visit without leaving the page. **Known+** means Known or higher. **Public** means the base tier, which can still include separate grants. **Unknown** means you have no report, the check failed, or the node doesn't share this information. Opening Connections alone doesn't contact anyone. Reports reset when your Home Node restarts.

Expand **Manage access** to preview changes to a peer's tier or circles and see which documents and assets they gain, lose, and keep. Removing a connection also revokes direct access and subscriptions. Blocking rejects future signed requests from that identity. Anyone can still read public pages anonymously.

To start a conversation, visit a person who has accepted you at Known or higher and choose **Identify as Me**. Use **Updates** to open a conversation, reply, or read a shared document. Opening a remote item sends a signed request to its host.

### 2. Run the Book Curator service

Leave the Home Node running and open a second terminal.

```bash
go -C server run ./cmd/book-curator \
  --addr 127.0.0.1:8090 \
  --handle localhost:8090 \
  --key-file ./book-curator-keys.json \
  --local-http=true
```

In **My Node**, save a sample list at `/lists/reading-list.md` with **Min Tier** set to `owner`. In **Browse**, visit `localhost:8090` and select **Share Reading List**. Review the path and recipient before approving. This demo requests access until revoked. You can revoke the grant under **Connections**.

The [multi-node test](server/internal/httpapi/e2e_test.go) exercises the service before, during, and after a grant, including streamed responses.

### 3. Export and import a Home Node

The archive includes the node’s private keys and owner token. Keep it private.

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

## Upgrading an existing node

- Back up the node first. On startup, a node with its root key available verifies and re-signs its own legacy server certificate with explicit admin scope. If the root key is offline, reissue that certificate with the root key before upgrading. Other unscoped keys are disabled. Re-enroll them with the permissions they need in **Passkeys & Keys**.
- Clients should keep the opaque `nextCursor` for each visitor and prefix. If a listing returns HTTP 410, fetch it again without a cursor and replace the cached listing. This also applies to old numeric cursors and after server restarts.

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
