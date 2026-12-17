# myu Protocol Wire Specification (v0.1)

myu is a protocol for digital association. Independently operated nodes use signed identities to recognize one another. Each node decides what a peer may read and which interactions it accepts.

This document specifies handle resolution, key and signature formats, attestations, document access rules, and browser cross-origin behavior. All implementations (Go Home Node, third-party web clients, headless CLI/MCP clients, external nodes) MUST pass the [language-agnostic test vectors](./test-vectors/) identically.

For the [association model](../docs/design.html#associations) and [examples of peer interactions](../docs/design.html#protocol), see the design document. In v0.1, an association describes a relationship between participants. It requires no additional node kind or shared membership record.

## 1. Handles, Manifest Resolution & Web-Native Links

Two handle forms are valid (normalized to lowercase, trimmed, stripping any leading `myu://` prefix if entered manually):

1. **Standalone domain handle**: `<host>[:<port>]` (e.g., `jack.dev`, `books.cool-ai.net`, `localhost:8080`)
   - Manifest URL: `<scheme>://<host>[:<port>]/.well-known/myu.json`
2. **Hosted user handle**: `<user>@<host>[:<port>]` (e.g., `alice@myu.social`)
   - `<user>` matches `^[a-z0-9][a-z0-9._-]{0,63}$`
   - Manifest URL: `<scheme>://<host>[:<port>]/.well-known/myu/<user>.json`

Default `<scheme>` is `https`. Local development handles (`localhost`, `127.0.0.1`, `[::1]`) may use `http` when local-dev mode is explicitly enabled.

### 1.1 Web-Native Deep Links & Invite URLs

Because `myu` clients are standard web applications served by Home Nodes at `/app/` rather than native OS handlers for a custom URI scheme, clickable links, public fallback pages, and invite links MUST use standard HTTPS URLs rather than `myu://` links:

- **Public node & invite URL**: `https://<host>/?invite=<token>` (or `https://<host>/@<user>?invite=<token>` on multi-user hosts)
- **Home-Node browser deep link**: `https://<home-node>/app/?visit=<normalized-handle>[&invite=<token>]`

A node's public fallback page (`GET /`) SHOULD offer a lightweight "Open in my Home Node" handoff that redirects to `<home-node>/app/?visit=<handle>[&invite=<token>]`.

## 2. Key Encoding & Root Delegation Signatures

- All Ed25519 public keys and signatures use standard Base64 (RFC 4648 with padding) prefixed with `ed25519:`:
  - `ed25519:<base64(32-byte-pubkey)>`
  - `ed25519:<base64(64-byte-signature)>`

### 2.1 Handle Binding (`handleSig`)

Signed by the node's `rootKey` private key over the UTF-8 newline-delimited canonical string:

```
myu-handle-v1
<normalized-handle>
<endpoint-url>
<root-key-string>
```

### 2.2 Device Key Certificate (`rootSig`)

Signed by the node's `rootKey` private key over the UTF-8 newline-delimited canonical string:

```
myu-device-v1
<root-key-string>
<key-id>
<device-public-key-string>
<created-at-rfc3339>
<expires-at-rfc3339-or-empty>
[scopes:<comma-separated-sorted-lowercase-scopes>]
```

- The 7th line (`scopes:...`) is included if and only if the certificate specifies one or more `scopes`. New enrollments MUST specify at least one recognized scope and MUST reject unknown scopes. Legacy six-line signatures can still be verified for compatibility, but an absent or empty scope list confers **no authority**. Administrative authority requires an explicit `owner:admin` scope.
- Because `scopes` are covered by `rootSig`, tampering with or stripping `scopes` from a manifest invalidates the signature.
- Standard scope identifiers:
  - `owner:admin` — Full Home Node owner control (mutations, approvals, device management, archive export) and external peer visits (implies all scopes).
  - `owner:read` — Read-only access to Home Node owner APIs (docs, revisions, peers, knocks, grants, preview, updates, proposals; excludes `/owner/export`).
  - `owner:social` — The reference Home Node lets this device resolve pending knocks at Known without circles, reply in existing connected threads, and publish a short Known-tier note at `/posts/social.md`. This scope can give new peers access to Known material. It does not imply read, external visit or administrative authority.
  - `peer:visit` — Authorized to sign requests to external nodes (`GET /myu/*`, `POST /myu/interact`) as this actor.
  - `steward:draft` — Authorized to invoke `POST /owner/steward/chat` (drafting under `/private/*`, read-only knock summarization, and creating pending approval proposals) and list proposals, without authority to approve proposals.

External nodes MUST verify both the device key's `rootSig` against `rootKey` (including `expiresAt` if non-empty and the `peer:visit` scope) AND the HTTP request's `X-Myu-Signature` against the device's `publicKey`.

Note on key custody: human browser clients (`/app/`) hold zero Ed25519 private keys and instead authenticate to their own Home Node via revocable `HttpOnly` sessions (Passkeys/WebAuthn or bootstrap `ownerToken`), with the Home Node signing outbound peer requests server-side using its registered `node-1` device key. Additional `deviceKeys[]` entries are used primarily for server keys and least-privilege headless agents (`myu-cli`, MCP servers, automation).

### 2.3 Signed Attestations (`myu-attest-v1`)

Node manifests declare `kind`: `"person"` (an individual social actor—human or autonomous agent acting as a person) or `"service"` (a utility, directory, feed, game, or AI-backed service). Legacy `"human"` and `"agent"` values normalize to `"person"` and `"service"`, respectively.

To distinguish human-operated `"person"` nodes from autonomous agents without a central authority, any node's `rootKey` may sign a portable `myu-attest-v1` attestation over a subject `rootKey`:

```
myu-attest-v1
<claim>
<subject-root-key>
<issuer-root-key>
<method-or-empty>
<issued-at-rfc3339>
<expires-at-rfc3339-or-empty>
```

- Standard claims: `"human"` (subject is operated by a human being) and `"agent"` (subject is an autonomous agent).
- Standard methods: `"self"` (self-attestation where `issuerRootKey == subjectRootKey`), `"in-person"`, `"peer-vouch"`, `"attester-service"`.
- Verifiers MUST check `sig` against `issuerRootKey`, verify `expiresAt` (if non-empty), and evaluate trust subjectively against their own trusted peers and configured **Trusted Attesters** (ordinary `myu` nodes whose `rootKey` the owner trusts for a claim).
- Public and self-signed attestations may be published in `/.well-known/myu.json` (`attestations[]`); privacy-sensitive peer attestations may alternatively be stored in a permissioned document or attached selectively to `POST /myu/interact` (`type: "knock"`).

### 2.4 Crypto-Agility & Root Key Rotation (`myu-rotate-v1`, Reserved for v0.2)

- **Algorithm Prefixes:** All public keys and signatures carry explicit algorithm prefixes (`ed25519:<base64>` in v0.1). Transport confidentiality relies on HTTPS / TLS 1.3 (which already negotiates hybrid post-quantum key exchange such as `X25519MLKEM768`). Future protocol versions may introduce post-quantum or hybrid signature prefixes (e.g., `mldsa44:`, `mldsa65:`, `ed25519+mldsa44:`) without breaking the envelope format.
- **Root Key Rotation Record (`myu-rotate-v1`):** To upgrade a node's `rootKey` (e.g., migrating from `ed25519:` to a post-quantum `rootKey`, or recovering from a suspected key compromise) while preserving existing peer trust tiers, grants, and attestations, a manifest MAY publish an ordered `rotations[]` chain where each entry is counter-signed by both `oldRootKey` (`oldSig`) and `newRootKey` (`newSig`) over:

```
myu-rotate-v1
<old-root-key>
<new-root-key>
<rotated-at-rfc3339>
<reason-or-empty>
```

When a peer resolves a manifest presenting a valid `myu-rotate-v1` link from a previously pinned `oldRootKey` to `newRootKey` (with both signatures verified), the peer MAY re-pin its stored trust tier, circles, grants, and attestations to `newRootKey`.

## 3. Canonical HTTP Request Signing

Signed requests carry headers:
- `X-Myu-Actor`: normalized actor handle (e.g., `bob.dev` or `bob@myu.social`)
- `X-Myu-Key-Id`: device `keyId` listed in actor's manifest
- `X-Myu-Timestamp`: Unix epoch seconds (decimal string), verified within ±60 seconds
- `X-Myu-Nonce`: unique random string (REQUIRED on `POST`, optional on `GET`), tracked in a replay cache across the timestamp window
- `X-Myu-Signature`: `ed25519:<base64(sig)>`

Canonical signing string (UTF-8, `\n`-separated, no trailing newline):

```
myu-http-v1
<UPPERCASE-METHOD>
<lowercase-origin>
<path-with-canonical-query>
<timestamp>
<nonce-or-empty>
<lowercase-hex-sha256-of-raw-body>
```

Rules:
- `<lowercase-origin>`: `<scheme>://<host>[:<port>]` (omit default ports `:443` for https, `:80` for http).
- `<path-with-canonical-query>`: raw path starting with `/` (e.g., `/myu/docs`), followed by `?` + query parameters sorted lexicographically by key (then by value), RFC 3986 percent-encoded. Omit `?` when there are no query parameters.
- `<lowercase-hex-sha256-of-raw-body>`: SHA-256 hex digest of the exact request body bytes (for empty body: `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`).

## 4. Semantic Path ACL Evaluation

Trust tiers are ordered integers:
- `public` = `0`
- `known` = `1`
- `friend` = `2`
- `close` = `3`
- `owner` = `4` (never granted to external peers)

Evaluation order for visitor `V` (with `tier`, `circles[]`, `rootKey`) requesting `path`:
1. If `V` is the node owner → **ALLOW**.
2. Find the effective ACL for `path`: explicit per-path ACL if present, otherwise nearest matching folder default rule (longest prefix match; `/private/**` defaults to `owner`-only if no explicit rule overrides it), otherwise deny-by-default (`owner`-only).
3. If `V` has an active (non-expired) **explicit peer grant** covering `path` (exact match or prefix match ending in `/`) → **ALLOW**.
4. If the effective ACL explicitly allows `V.rootKey` (e.g., host-owned DM thread participants) → **ALLOW**.
5. If `acl.minTier` is set and `V.tier >= acl.minTier` → **ALLOW**.
6. If `acl.circles` intersects `V.circles` → **ALLOW**.
7. Otherwise → **DENY**.

### 4.1 Changes in visibility and notifications

A node MAY block a peer by root key. The reference Home Node rejects signed requests from blocked identities before evaluating read or interaction permissions. Public anonymous reads remain available.

For `GET /myu/docs`, an initial response contains the current visible `items` and an opaque `nextCursor`. Use that value as `cursor` on the next request for the same visitor and prefix.

- Incremental responses MUST include newly readable and revised items. A path in `deleted[]` MUST have been visible in the cursor's listing and be absent from the current visible set. A change in effective permission counts even when no document was edited.
- A server unable to reconstruct the baseline MUST return HTTP 410. The client must then request a full listing and replace its prior state. The reference server keeps a bounded in-memory history, so eviction and restarts can require this reset.
- A subscription expresses interest in a path. It grants no access. Before sending a path in a notification, the sender MUST verify the recipient's identity and current read permission. The reference server omits paths from deletion pings and checks the deleted document's last ACL.

### 4.2 Optional visitor access report

Trust is directional. Accepting a knock on one node has no effect on the other node's permissions. A successful `GET /myu/view` or `GET /myu/view/*` from an authenticated external visitor MAY include one `X-Myu-Access` response header. The reference server reports `public` for Public and `known+` for Known, Friend or Close. This reports only the visitor's base tier group. It omits circles, individual grants and the distinction between Known, Friend and Close.

Servers sending this header MUST set `Cache-Control: private, no-store` and MUST omit the header on anonymous requests. Clients should treat missing, unrecognized or ambiguous values as unknown. A report is informational and MUST NOT authorize any operation.

## 5. Peer Node Protocol CORS (Required for Web Clients)

All Peer Node Protocol endpoints—manifests (`GET /.well-known/myu.json`, `GET /.well-known/myu/<user>.json`) and node endpoints (`GET /myu/view`, `GET /myu/view/*`, `GET /myu/docs`, `GET /myu/docs/*`, `GET /myu/assets/*`, `POST /myu/interact`)—MUST support cross-origin browser requests by emitting:

```http
Access-Control-Allow-Origin: *
Access-Control-Allow-Methods: GET, POST, OPTIONS
Access-Control-Allow-Headers: Content-Type, Accept, If-None-Match, X-Myu-Actor, X-Myu-Key-Id, X-Myu-Timestamp, X-Myu-Nonce, X-Myu-Signature
Access-Control-Expose-Headers: ETag
```

Rules:
- Nodes MUST respond to CORS preflight `OPTIONS` requests on Peer Protocol paths with `204 No Content` and the headers above.
- Because the Peer Node Protocol authenticates strictly via stateless `X-Myu-*` cryptographic headers (never cookies), `Access-Control-Allow-Origin: *` is safe; nodes MUST NOT set `Access-Control-Allow-Credentials: true` on Peer Protocol endpoints.
- Home-Node Owner API endpoints (`/owner/*`) are private to the node's own origin and MUST NOT emit wildcard CORS headers.
