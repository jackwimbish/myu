import React, { useEffect, useState } from "react";
import {
  isPasskeySupported,
  loginWithOwnerToken,
  loginWithPasskey,
  ownerRequest,
  registerPasskey,
} from "../bridge/client";
import type {
  AuthSessionInfo,
  BrowserSession,
  DeviceKey,
  DeviceScope,
  Doc,
  KnockRecord,
  PasskeyRecord,
  PeerRecord,
  ScopedGrant,
  Tier,
  UpdateEvent,
  ViewResponse,
} from "../protocol/types";
import { ViewRenderer } from "./ViewRenderer";

interface OwnerPanelsProps {
  tab: "my-node" | "connections" | "updates" | "settings";
  auth: AuthSessionInfo;
  docsTick?: number;
  connectionsTick?: number;
  updatesTick?: number;
  onAuthChanged: (a: AuthSessionInfo) => void;
  onNavigateNode: (handle: string) => void;
  onRefreshRelationships: () => void;
}

export const OwnerPanels: React.FC<OwnerPanelsProps> = ({
  tab,
  auth,
  docsTick = 0,
  connectionsTick = 0,
  updatesTick = 0,
  onAuthChanged,
  onNavigateNode,
  onRefreshRelationships,
}) => {
  const [error, setError] = useState<string>("");
  const [notice, setNotice] = useState<string>("");

  // Login form (when unauthenticated)
  const [tokenInput, setTokenInput] = useState("");

  // My Node + Preview As + Doc Editor state
  const [previewAs, setPreviewAs] = useState<string>("public");
  const [previewView, setPreviewView] = useState<ViewResponse | null>(null);
  const [docs, setDocs] = useState<Doc[]>([]);
  const [editPath, setEditPath] = useState("/posts/hello.md");
  const [editBody, setEditBody] = useState("# Hello from myu\n\nPrivate by default, progressive by design.");
  const [editTier, setEditTier] = useState<Tier>("public");
  const [editCircles, setEditCircles] = useState("");
  const [revisions, setRevisions] = useState<Doc[]>([]);

  // Connections & Trust state
  const [peers, setPeers] = useState<PeerRecord[]>([]);
  const [knocks, setKnocks] = useState<KnockRecord[]>([]);
  const [grants, setGrants] = useState<ScopedGrant[]>([]);
  const [inviteTier, setInviteTier] = useState<Tier>("friend");
  const [inviteLink, setInviteLink] = useState("");

  // Updates feed
  const [updates, setUpdates] = useState<UpdateEvent[]>([]);

  // Sessions, Passkeys & Scoped Agent Keys state
  const [sessions, setSessions] = useState<BrowserSession[]>([]);
  const [passkeys, setPasskeys] = useState<PasskeyRecord[]>([]);
  const [passkeyLabel, setPasskeyLabel] = useState("");
  const [passkeyBusy, setPasskeyBusy] = useState(false);
  const [enrolledDevices, setEnrolledDevices] = useState<DeviceKey[]>([]);
  const [agentKeyId, setAgentKeyId] = useState("agent-cli-1");
  const [agentPublicKey, setAgentPublicKey] = useState("");
  const [agentScopes, setAgentScopes] = useState<DeviceScope[]>(["peer:visit", "steward:draft"]);

  const loadSessionsAndKeys = async () => {
    setError("");
    try {
      const [statusRes, sessRes, pkRes] = await Promise.all([
        ownerRequest<{ deviceKeys: DeviceKey[] }>("GET", "/owner/status"),
        ownerRequest<{ sessions: BrowserSession[] }>("GET", "/owner/sessions"),
        ownerRequest<{ passkeys: PasskeyRecord[] }>("GET", "/owner/passkeys"),
      ]);
      setEnrolledDevices(statusRes.deviceKeys ?? []);
      setSessions(sessRes.sessions ?? []);
      setPasskeys(pkRes.passkeys ?? []);
    } catch (e) {
      setError(String(e));
    }
  };

  const loadMyNode = async () => {
    setError("");
    try {
      const [docRes, prevRes] = await Promise.all([
        ownerRequest<{ items: Doc[] }>("GET", "/owner/docs?includeBody=true"),
        ownerRequest<{ view: ViewResponse }>("GET", `/owner/preview?as=${encodeURIComponent(previewAs)}`),
      ]);
      setDocs(docRes.items ?? []);
      setPreviewView(prevRes.view);
    } catch (e) {
      setError(String(e));
    }
  };

  const loadConnections = async () => {
    setError("");
    try {
      const [pRes, kRes, gRes] = await Promise.all([
        ownerRequest<{ peers: PeerRecord[] }>("GET", "/owner/peers"),
        ownerRequest<{ knocks: KnockRecord[] }>("GET", "/owner/knocks"),
        ownerRequest<{ grants: ScopedGrant[] }>("GET", "/owner/grants"),
      ]);
      setPeers(pRes.peers ?? []);
      setKnocks(kRes.knocks ?? []);
      setGrants(gRes.grants ?? []);
    } catch (e) {
      setError(String(e));
    }
  };

  const loadUpdates = async () => {
    setError("");
    try {
      const res = await ownerRequest<{ updates: UpdateEvent[] }>("GET", "/owner/updates");
      setUpdates(res.updates ?? []);
    } catch (e) {
      setError(String(e));
    }
  };

  useEffect(() => {
    if (!auth.authenticated) return;
    if (tab === "my-node") void loadMyNode();
    if (tab === "connections") void loadConnections();
    if (tab === "updates") void loadUpdates();
    if (tab === "settings") void loadSessionsAndKeys();
  }, [tab, previewAs, auth.authenticated, docsTick, connectionsTick, updatesTick]);

  if (!auth.authenticated) {
    const hasPasskeys = (auth.passkeyCount ?? 0) > 0 && isPasskeySupported();
    return (
      <div>
        <h2>Sign In to {auth.handle || "Your Home Node"}</h2>
        <div className="card" style={{ maxWidth: 480 }}>
          <h4>Home-Node Session Login</h4>
          <p className="muted">
            Signing in sets an <code>HttpOnly</code> session cookie on{" "}
            <strong className="mono">{auth.handle || window.location.host}</strong>. Your Home Node
            signs all outbound identified visits on your behalf—zero private keys stored in browser
            storage.
          </p>

          {hasPasskeys && (
            <div style={{ marginTop: 14, paddingBottom: 14, borderBottom: "1px solid var(--border)" }}>
              <button
                type="button"
                className="btn btn-primary"
                style={{ width: "100%" }}
                disabled={passkeyBusy}
                onClick={async () => {
                  setError("");
                  setPasskeyBusy(true);
                  try {
                    const next = await loginWithPasskey();
                    onAuthChanged({ ...next, passkeyCount: auth.passkeyCount });
                  } catch (err) {
                    setError(String(err));
                  } finally {
                    setPasskeyBusy(false);
                  }
                }}
              >
                {passkeyBusy ? "Waiting for Passkey..." : "Sign In with Passkey"}
              </button>
            </div>
          )}

          <form
            style={{ display: "grid", gap: 10, marginTop: 12 }}
            onSubmit={async (e) => {
              e.preventDefault();
              setError("");
              try {
                const next = await loginWithOwnerToken(tokenInput);
                setTokenInput("");
                onAuthChanged({ ...next, passkeyCount: auth.passkeyCount });
              } catch (err) {
                setError(String(err));
              }
            }}
          >
            <input
              type="text"
              name="username"
              autoComplete="username"
              value={auth.handle || window.location.host}
              readOnly
              tabIndex={-1}
              aria-hidden="true"
              style={{ position: "absolute", width: 1, height: 1, opacity: 0, pointerEvents: "none" }}
            />
            <label>
              <div className="muted">
                {hasPasskeys ? "Owner Token (Bootstrap / Recovery)" : "Owner Token"}
              </div>
              <input
                className="input mono"
                name="password"
                type="password"
                autoComplete="current-password"
                placeholder="Paste ownerToken from myud config.json"
                value={tokenInput}
                onChange={(e) => setTokenInput(e.target.value)}
                required
              />
            </label>
            <button type="submit" className={hasPasskeys ? "btn" : "btn btn-primary"}>
              {hasPasskeys ? "Sign In with Owner Token" : "Sign In"}
            </button>
          </form>
          {error && <p style={{ color: "var(--red)", marginTop: 10 }}>{error}</p>}
        </div>
      </div>
    );
  }

  if (tab === "settings") {
    const algLabel = (alg: number) =>
      alg === -7 ? "ES256" : alg === -8 ? "Ed25519" : alg === -257 ? "RS256" : `alg:${alg}`;
    return (
      <div>
        <div className="between" style={{ marginBottom: 14 }}>
          <h2 style={{ margin: 0 }}>Passkeys, Sessions &amp; Scoped Keys</h2>
          <button className="btn btn-sm" onClick={() => void loadSessionsAndKeys()}>
            Refresh
          </button>
        </div>

        <div className="card">
          <div className="between" style={{ marginBottom: 6 }}>
            <h4 style={{ margin: 0 }}>Home-Node Signing Custody</h4>
            <span className="badge badge-green">Signed in to {auth.handle}</span>
          </div>
          <p className="muted">
            Identified visits and private media loads are signed server-side by{" "}
            <code className="mono">{auth.handle}</code> (key <code>node-1</code>) using your
            revocable <code>HttpOnly</code> browser session. Logged-in anonymous visits also proxy
            through your Home Node with identity headers stripped.
          </p>
          {notice && <p style={{ color: "var(--accent)", marginTop: 8 }}>{notice}</p>}
          {error && <p style={{ color: "var(--red)", marginTop: 8 }}>{error}</p>}
        </div>

        {/* Passkeys (WebAuthn) */}
        <div className="card">
          <div className="between" style={{ marginBottom: 8 }}>
            <h4 style={{ margin: 0 }}>Passkeys ({passkeys.length})</h4>
            {!isPasskeySupported() && (
              <span className="badge badge-muted">WebAuthn unavailable in this browser</span>
            )}
          </div>
          <p className="muted" style={{ marginTop: 0 }}>
            Enroll a Touch ID, Face ID, YubiKey, or 1Password Passkey for phishing-resistant sign-in
            without pasting your static owner token.
          </p>
          {passkeys.length === 0 ? (
            <p className="muted">No passkeys enrolled yet.</p>
          ) : (
            passkeys.map((pk) => (
              <div
                key={pk.id}
                className="between"
                style={{ padding: "8px 0", borderBottom: "1px solid var(--border)" }}
              >
                <div>
                  <strong>{pk.label}</strong>{" "}
                  <span className="badge badge-blue">{algLabel(pk.alg)}</span>
                  <div className="muted mono">
                    {pk.id} · added {new Date(pk.createdAt).toLocaleDateString()}
                    {pk.lastUsedAt ? ` · last used ${new Date(pk.lastUsedAt).toLocaleString()}` : ""}
                  </div>
                </div>
                <button
                  className="btn btn-sm btn-danger"
                  onClick={async () => {
                    setError("");
                    try {
                      await ownerRequest("DELETE", `/owner/passkeys/${pk.id}`);
                      await loadSessionsAndKeys();
                      onAuthChanged({ ...auth, passkeyCount: Math.max(0, passkeys.length - 1) });
                      setNotice(`Revoked passkey ${pk.label}.`);
                    } catch (e) {
                      setError(String(e));
                    }
                  }}
                >
                  Revoke
                </button>
              </div>
            ))
          )}
          {isPasskeySupported() && (
            <div className="row" style={{ marginTop: 12 }}>
              <input
                className="input"
                style={{ maxWidth: 260 }}
                autoComplete="off"
                data-1p-ignore="true"
                data-lpignore="true"
                data-bwignore="true"
                placeholder="Label (optional, e.g. MacBook Touch ID)"
                value={passkeyLabel}
                onChange={(e) => setPasskeyLabel(e.target.value)}
              />
              <button
                type="button"
                className="btn btn-primary btn-sm"
                disabled={passkeyBusy}
                onClick={async () => {
                  setError("");
                  setNotice("");
                  setPasskeyBusy(true);
                  try {
                    const created = await registerPasskey(passkeyLabel);
                    setPasskeyLabel("");
                    await loadSessionsAndKeys();
                    onAuthChanged({ ...auth, passkeyCount: passkeys.length + 1 });
                    setNotice(`Enrolled passkey "${created.label}".`);
                  } catch (e) {
                    setError(String(e));
                  } finally {
                    setPasskeyBusy(false);
                  }
                }}
              >
                {passkeyBusy ? "Waiting for Authenticator..." : "Add Passkey"}
              </button>
            </div>
          )}
        </div>

        {/* Active Browser Sessions */}
        <div className="card">
          <h4>Active Browser Sessions ({sessions.length})</h4>
          {sessions.length === 0 ? (
            <p className="muted">No active browser sessions.</p>
          ) : (
            sessions.map((s) => (
              <div
                key={s.id}
                className="between"
                style={{ padding: "8px 0", borderBottom: "1px solid var(--border)" }}
              >
                <div>
                  <strong>{s.label}</strong>{" "}
                  {s.id === auth.sessionId && (
                    <span className="badge badge-green">This browser</span>
                  )}
                  <div className="muted mono">
                    {s.id} · last seen {new Date(s.lastSeenAt).toLocaleString()}
                  </div>
                </div>
                <button
                  className="btn btn-sm btn-danger"
                  onClick={async () => {
                    await ownerRequest("DELETE", `/owner/sessions/${s.id}`);
                    await loadSessionsAndKeys();
                    setNotice(`Revoked browser session ${s.id}.`);
                  }}
                >
                  Revoke
                </button>
              </div>
            ))
          )}
        </div>

        {/* Enrolled & Scoped CLI/Agent Keys */}
        <div className="grid-2">
          <div className="card">
            <h4>Enrolled Device &amp; Agent Keys ({enrolledDevices.length})</h4>
            {enrolledDevices.map((dk) => {
              const scopes = dk.scopes && dk.scopes.length > 0 ? dk.scopes : ["owner:admin"];
              return (
                <div
                  key={dk.keyId}
                  className="between"
                  style={{ padding: "8px 0", borderBottom: "1px solid var(--border)" }}
                >
                  <div>
                    <strong className="mono">{dk.keyId}</strong>
                    <div className="row" style={{ marginTop: 4 }}>
                      {scopes.map((sc) => (
                        <span
                          key={sc}
                          className={`badge ${sc === "owner:admin" ? "badge-amber" : "badge-blue"}`}
                        >
                          {sc}
                        </span>
                      ))}
                    </div>
                  </div>
                  {dk.keyId !== "node-1" && (
                    <button
                      className="btn btn-sm btn-danger"
                      onClick={async () => {
                        setError("");
                        try {
                          await ownerRequest("DELETE", `/owner/devices/${dk.keyId}`);
                          await loadSessionsAndKeys();
                          setNotice(`Revoked device key ${dk.keyId}.`);
                        } catch (e) {
                          setError(String(e));
                        }
                      }}
                    >
                      Revoke
                    </button>
                  )}
                </div>
              );
            })}
          </div>

          <div className="card">
            <h4>Enroll Scoped Agent / CLI Key</h4>
            <p className="muted">
              Delegate a least-privilege Ed25519 key for <code>myu-cli</code> or an MCP agent.
              Scopes are bound into the root-signed certificate (<code>rootSig</code>).
            </p>
            <div style={{ display: "grid", gap: 8 }}>
              <input
                className="input mono"
                autoComplete="off"
                data-1p-ignore="true"
                data-lpignore="true"
                data-bwignore="true"
                placeholder="agent-cli-1"
                value={agentKeyId}
                onChange={(e) => setAgentKeyId(e.target.value)}
              />
              <input
                className="input mono"
                autoComplete="off"
                data-1p-ignore="true"
                data-lpignore="true"
                data-bwignore="true"
                placeholder="ed25519:base64-public-key..."
                value={agentPublicKey}
                onChange={(e) => setAgentPublicKey(e.target.value)}
              />
              <div className="row">
                {(["peer:visit", "owner:read", "steward:draft", "owner:admin"] as DeviceScope[]).map(
                  (sc) => {
                    const active = agentScopes.includes(sc);
                    return (
                      <label key={sc} className="row" style={{ gap: 4, fontSize: 12 }}>
                        <input
                          type="checkbox"
                          checked={active}
                          onChange={(e) => {
                            setAgentScopes((prev) =>
                              e.target.checked
                                ? [...prev, sc]
                                : prev.filter((item) => item !== sc)
                            );
                          }}
                        />
                        <code className="mono">{sc}</code>
                      </label>
                    );
                  }
                )}
              </div>
              <button
                className="btn btn-primary"
                disabled={!agentKeyId.trim() || !agentPublicKey.trim() || agentScopes.length === 0}
                onClick={async () => {
                  setError("");
                  setNotice("");
                  try {
                    await ownerRequest("POST", "/owner/devices", {
                      keyId: agentKeyId.trim(),
                      publicKey: agentPublicKey.trim(),
                      scopes: agentScopes,
                    });
                    setAgentPublicKey("");
                    await loadSessionsAndKeys();
                    setNotice(`Enrolled scoped key ${agentKeyId.trim()} (${agentScopes.join(", ")}).`);
                  } catch (e) {
                    setError(String(e));
                  }
                }}
              >
                Sign &amp; Enroll Scoped Key
              </button>
            </div>
          </div>
        </div>
      </div>
    );
  }

  if (tab === "my-node") {
    return (
      <div>
        <div className="between" style={{ marginBottom: 14 }}>
          <h2 style={{ margin: 0 }}>My Node ({auth.handle})</h2>
          <button className="btn btn-sm" onClick={() => void loadMyNode()}>
            Refresh
          </button>
        </div>

        {/* Preview As Switcher */}
        <div className="preview-bar">
          <strong style={{ fontSize: 13 }}>Preview As:</strong>
          {(["owner", "public", "known", "friend", "close"] as const).map((mode) => (
            <button
              key={mode}
              className={`btn btn-sm ${previewAs === mode ? "btn-primary" : ""}`}
              onClick={() => setPreviewAs(mode)}
            >
              {mode}
            </button>
          ))}
          <input
            className="input mono"
            style={{ width: 190 }}
            autoComplete="off"
            data-1p-ignore="true"
            data-lpignore="true"
            data-bwignore="true"
            placeholder="circle:family or peer:bob.dev"
            value={previewAs}
            onChange={(e) => setPreviewAs(e.target.value)}
          />
        </div>

        {error && <div className="card" style={{ borderColor: "var(--red)" }}>{error}</div>}
        {notice && <div className="card" style={{ borderColor: "var(--accent)" }}>{notice}</div>}

        {previewView && (
          <div className="card">
            <div className="between" style={{ marginBottom: 10 }}>
              <span className="badge badge-amber">Deterministic Live Preview ({previewAs})</span>
              <span className="muted">Same ACL filter real visitors hit</span>
            </div>
            <ViewRenderer
              manifest={null}
              view={previewView}
              identified={false}
              allowedExternalOrigins={[]}
              onNavigate={onNavigateNode}
              onInteract={async () => ({
                status: 200,
                contentType: "application/json",
                body: "{}",
                sseChunks: [],
              })}
              onRequestIdentify={() => {}}
              onRequestGrant={() => {}}
            />
          </div>
        )}

        {/* Direct Manual Doc Tree & Editor Escape Hatch */}
        <div className="grid-2">
          <div className="card">
            <h4>Document Tree ({docs.length})</h4>
            {docs.map((d) => (
              <div
                key={d.path}
                className="between"
                style={{ padding: "6px 0", borderBottom: "1px solid var(--border)" }}
              >
                <button
                  className="btn btn-sm"
                  onClick={async () => {
                    setEditPath(d.path);
                    setEditBody(d.body ?? "");
                    setEditTier(d.acl?.minTier ?? "owner");
                    setEditCircles((d.acl?.circles ?? []).join(", "));
                    try {
                      const revRes = await ownerRequest<{ revisions: Doc[] }>(
                        "GET",
                        `/owner/revisions${d.path}`
                      );
                      setRevisions(revRes.revisions ?? []);
                    } catch {
                      setRevisions([]);
                    }
                  }}
                >
                  {d.path}
                </button>
                <span className="badge badge-muted">
                  {d.acl?.minTier ?? "owner"} · rev {d.rev}
                </span>
              </div>
            ))}
          </div>

          <div className="card">
            <h4>Direct Document Editor</h4>
            <div style={{ display: "grid", gap: 8 }}>
              <input
                className="input mono"
                autoComplete="off"
                data-1p-ignore="true"
                data-lpignore="true"
                data-bwignore="true"
                value={editPath}
                onChange={(e) => setEditPath(e.target.value)}
                placeholder="/posts/hello.md"
              />
              <div className="row">
                <select
                  className="select"
                  style={{ width: 140 }}
                  value={editTier}
                  onChange={(e) => setEditTier(e.target.value as Tier)}
                >
                  <option value="owner">owner (private)</option>
                  <option value="close">close</option>
                  <option value="friend">friend</option>
                  <option value="known">known</option>
                  <option value="public">public</option>
                </select>
                <input
                  className="input"
                  style={{ flex: 1 }}
                  autoComplete="off"
                  data-1p-ignore="true"
                  data-lpignore="true"
                  data-bwignore="true"
                  placeholder="Optional circles (comma-separated)"
                  value={editCircles}
                  onChange={(e) => setEditCircles(e.target.value)}
                />
              </div>
              <textarea
                className="textarea"
                autoComplete="off"
                data-1p-ignore="true"
                data-lpignore="true"
                data-bwignore="true"
                value={editBody}
                onChange={(e) => setEditBody(e.target.value)}
              />
              <button
                className="btn btn-primary"
                onClick={async () => {
                  setError("");
                  setNotice("");
                  try {
                    const circles = editCircles
                      .split(",")
                      .map((c) => c.trim())
                      .filter(Boolean);
                    await ownerRequest("PUT", `/owner/docs${editPath}`, {
                      contentType: editPath.endsWith(".json") ? "application/json" : "text/markdown",
                      body: editBody,
                      acl: { minTier: editTier, circles },
                    });
                    setNotice(`Saved ${editPath} (new immutable revision created).`);
                    await loadMyNode();
                  } catch (e) {
                    setError(String(e));
                  }
                }}
              >
                Save Document
              </button>
            </div>

            {revisions.length > 0 && (
              <div style={{ marginTop: 12 }}>
                <div className="muted" style={{ marginBottom: 4 }}>Addressable Revisions (Undo):</div>
                <div className="row">
                  {revisions.map((r) => (
                    <button
                      key={r.rev}
                      className="btn btn-sm"
                      onClick={() => setEditBody(r.body ?? "")}
                    >
                      Load rev {r.rev}
                    </button>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    );
  }

  if (tab === "connections") {
    return (
      <div>
        <div className="between" style={{ marginBottom: 14 }}>
          <h2 style={{ margin: 0 }}>Connections, Knocks &amp; AI Grants</h2>
          <button className="btn btn-sm" onClick={() => void loadConnections()}>
            Refresh
          </button>
        </div>
        {error && <div className="card" style={{ borderColor: "var(--red)" }}>{error}</div>}

        <div className="card">
          <h4>Incoming Knocks ({knocks.filter((k) => k.status === "pending").length} pending)</h4>
          {knocks.length === 0 ? (
            <p className="muted">No incoming knocks yet.</p>
          ) : (
            knocks.map((k) => (
              <div
                key={k.id}
                style={{ padding: "10px 0", borderBottom: "1px solid var(--border)" }}
              >
                <div className="between">
                  <div>
                    <strong className="mono">{k.handle}</strong>{" "}
                    <span className="badge badge-muted">{k.status}</span>
                    {k.vouchedBy && k.vouchedBy.length > 0 && (
                      <span className="badge badge-green" style={{ marginLeft: 6 }}>
                        Vouched by {k.vouchedBy.join(", ")}
                      </span>
                    )}
                  </div>
                  {k.status === "pending" && (
                    <div className="row">
                      <button
                        className="btn btn-sm btn-primary"
                        onClick={async () => {
                          await ownerRequest("POST", `/owner/knocks/${k.id}`, {
                            decision: "approved",
                            tier: "friend",
                          });
                          await loadConnections();
                          onRefreshRelationships();
                        }}
                      >
                        Approve (Friend)
                      </button>
                      <button
                        className="btn btn-sm"
                        onClick={async () => {
                          await ownerRequest("POST", `/owner/knocks/${k.id}`, {
                            decision: "approved",
                            tier: "known",
                          });
                          await loadConnections();
                          onRefreshRelationships();
                        }}
                      >
                        Approve (Known)
                      </button>
                      <button
                        className="btn btn-sm btn-danger"
                        onClick={async () => {
                          await ownerRequest("POST", `/owner/knocks/${k.id}`, {
                            decision: "ignored",
                          });
                          await loadConnections();
                        }}
                      >
                        Ignore
                      </button>
                    </div>
                  )}
                </div>
                <p className="muted" style={{ margin: "6px 0 0" }}>{k.note}</p>
              </div>
            ))
          )}
        </div>

        <div className="card">
          <h4>Mint One-Time Invite Link</h4>
          <div className="row">
            <select
              className="select"
              style={{ width: 140 }}
              value={inviteTier}
              onChange={(e) => setInviteTier(e.target.value as Tier)}
            >
              <option value="known">Known</option>
              <option value="friend">Friend</option>
              <option value="close">Close</option>
            </select>
            <button
              className="btn btn-primary"
              onClick={async () => {
                const res = await ownerRequest<{ link: string }>("POST", "/owner/invites", {
                  tier: inviteTier,
                });
                setInviteLink(res.link);
              }}
            >
              Generate Invite
            </button>
          </div>
          {inviteLink && <div className="diff-box">{inviteLink}</div>}
        </div>

        <div className="card">
          <h4>Active Scoped Read Grants ({grants.length})</h4>
          {grants.length === 0 ? (
            <p className="muted">No external AI service grants active.</p>
          ) : (
            grants.map((g) => (
              <div
                key={g.id}
                className="between"
                style={{ padding: "8px 0", borderBottom: "1px solid var(--border)" }}
              >
                <div>
                  <strong className="mono">{g.handle || g.rootKey.slice(0, 18)}</strong>{" "}
                  <span className="badge badge-amber">{g.path}</span>
                </div>
                <button
                  className="btn btn-sm btn-danger"
                  onClick={async () => {
                    await ownerRequest("DELETE", `/owner/grants/${g.id}`);
                    await loadConnections();
                    onRefreshRelationships();
                  }}
                >
                  Revoke Immediately
                </button>
              </div>
            ))
          )}
        </div>

        <div className="card">
          <h4>Connected Peers ({peers.length})</h4>
          {peers.map((p) => (
            <div
              key={p.rootKey}
              className="between"
              style={{ padding: "8px 0", borderBottom: "1px solid var(--border)" }}
            >
              <div>
                <button className="btn btn-sm" onClick={() => onNavigateNode(p.handle)}>
                  {p.handle}
                </button>{" "}
                <span className="badge badge-green">{p.tier}</span>
                {p.circles?.map((c) => (
                  <span key={c} className="badge badge-blue" style={{ marginLeft: 4 }}>
                    {c}
                  </span>
                ))}
              </div>
            </div>
          ))}
        </div>
      </div>
    );
  }

  return (
    <div>
      <div className="between" style={{ marginBottom: 14 }}>
        <h2 style={{ margin: 0 }}>Updates &amp; Pings</h2>
        <button className="btn btn-sm" onClick={() => void loadUpdates()}>
          Refresh
        </button>
      </div>
      {error && <div className="card" style={{ borderColor: "var(--red)" }}>{error}</div>}
      {updates.length === 0 ? (
        <div className="card">
          <p className="muted">No updates or pings received yet.</p>
        </div>
      ) : (
        updates.map((u) => (
          <div key={u.id} className="card">
            <div className="between">
              <div>
                <strong className="mono">{u.peerHandle}</strong>{" "}
                <span className="badge badge-blue">{u.reason}</span>
              </div>
              <span className="muted">{new Date(u.createdAt).toLocaleTimeString()}</span>
            </div>
            <p style={{ margin: "6px 0 0" }}>{u.summary}</p>
            {u.docPath && <div className="muted mono">{u.docPath}</div>}
          </div>
        ))
      )}
    </div>
  );
};
