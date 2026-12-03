import React, { useEffect, useState } from "react";
import {
  configureHomeNode,
  enrollDeviceWithHomeNode,
  ownerRequest,
} from "../bridge/client";
import type {
  DeviceIdentity,
  DeviceKey,
  DeviceScope,
  Doc,
  HomeNodeSession,
  KnockRecord,
  PeerRecord,
  ScopedGrant,
  Tier,
  UpdateEvent,
  ViewResponse,
} from "../protocol/types";
import { ViewRenderer } from "./ViewRenderer";

interface OwnerPanelsProps {
  tab: "my-node" | "connections" | "updates" | "settings";
  session: HomeNodeSession;
  deviceIdentity: DeviceIdentity | null;
  onSessionSaved: (s: HomeNodeSession) => void;
  onNavigateNode: (handle: string) => void;
  onRefreshGrants: () => void;
}

export const OwnerPanels: React.FC<OwnerPanelsProps> = ({
  tab,
  session,
  deviceIdentity,
  onSessionSaved,
  onNavigateNode,
  onRefreshGrants,
}) => {
  const [error, setError] = useState<string>("");
  const [notice, setNotice] = useState<string>("");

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

  // Home Node Settings & Scoped Device Keys form
  const [formSession, setFormSession] = useState<HomeNodeSession>(session);
  const [enrolledDevices, setEnrolledDevices] = useState<DeviceKey[]>([]);
  const [agentKeyId, setAgentKeyId] = useState("agent-cli-1");
  const [agentPublicKey, setAgentPublicKey] = useState("");
  const [agentScopes, setAgentScopes] = useState<DeviceScope[]>(["peer:visit", "steward:draft"]);

  useEffect(() => {
    setFormSession(session);
  }, [session]);

  const loadDevices = async () => {
    if (!session.ownerToken) return;
    try {
      const res = await ownerRequest<{ deviceKeys: DeviceKey[] }>("GET", "/owner/status");
      setEnrolledDevices(res.deviceKeys ?? []);
    } catch {
      // ignore if node unreachable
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
    if (!session.ownerToken) return;
    if (tab === "my-node") void loadMyNode();
    if (tab === "connections") void loadConnections();
    if (tab === "updates") void loadUpdates();
    if (tab === "settings") void loadDevices();
  }, [tab, previewAs, session.ownerToken]);

  if (tab === "settings" || (!session.ownerToken && tab !== "my-node")) {
    return (
      <div>
        <h2>Home Node &amp; Device Key</h2>
        <div className="card">
          <h4>Connect to Your Home Node (<code>myud</code>)</h4>
          <div style={{ display: "grid", gap: 10 }}>
            <label>
              <div className="muted">Home Node Handle</div>
              <input
                className="input mono"
                value={formSession.handle}
                onChange={(e) => setFormSession({ ...formSession, handle: e.target.value })}
              />
            </label>
            <label>
              <div className="muted">Home Node Base URL</div>
              <input
                className="input mono"
                value={formSession.baseUrl}
                onChange={(e) => setFormSession({ ...formSession, baseUrl: e.target.value })}
              />
            </label>
            <label>
              <div className="muted">Owner Bearer Token (printed on <code>myud serve</code> startup)</div>
              <input
                className="input mono"
                type="password"
                value={formSession.ownerToken}
                onChange={(e) => setFormSession({ ...formSession, ownerToken: e.target.value })}
              />
            </label>
            <label className="row">
              <input
                type="checkbox"
                checked={formSession.allowLocalHttp}
                onChange={(e) =>
                  setFormSession({ ...formSession, allowLocalHttp: e.target.checked })
                }
              />
              <span className="muted">Allow local HTTP handles (<code>localhost:*</code>) for dev</span>
            </label>
            <div className="row">
              <button
                className="btn btn-primary"
                onClick={async () => {
                  setError("");
                  setNotice("");
                  await configureHomeNode(formSession);
                  onSessionSaved(formSession);
                  setNotice("Home node configuration saved.");
                }}
              >
                Save Home Node
              </button>
              <button
                className="btn"
                onClick={async () => {
                  setError("");
                  setNotice("");
                  try {
                    await configureHomeNode(formSession);
                    onSessionSaved(formSession);
                    const cert = await enrollDeviceWithHomeNode();
                    setNotice(`Enrolled device key (${String(cert.keyId)}) with rootSig!`);
                  } catch (e) {
                    setError(String(e));
                  }
                }}
              >
                Enroll Desktop Device Key
              </button>
            </div>
          </div>
          {notice && <p style={{ color: "var(--accent)", marginTop: 10 }}>{notice}</p>}
          {error && <p style={{ color: "var(--red)", marginTop: 10 }}>{error}</p>}
        </div>

        {deviceIdentity && (
          <div className="card">
            <h4>Local Desktop Device Identity</h4>
            <div className="diff-box">
              {`KEY ID:    ${deviceIdentity.keyId}\nSTORAGE:   ${deviceIdentity.storageBackend}\nPUBLICKEY: ${deviceIdentity.publicKey}`}
            </div>
          </div>
        )}

        {session.ownerToken && (
          <div className="grid-2">
            <div className="card">
              <div className="between" style={{ marginBottom: 8 }}>
                <h4 style={{ margin: 0 }}>Enrolled Device Keys ({enrolledDevices.length})</h4>
                <button className="btn btn-sm" onClick={() => void loadDevices()}>Refresh</button>
              </div>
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
                            await loadDevices();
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
                Delegate a least-privilege Ed25519 key for a headless agent or script. Scopes are
                bound into the root-signed certificate (<code>rootSig</code>) and enforced by your
                Home Node and external peers.
              </p>
              <div style={{ display: "grid", gap: 8 }}>
                <input
                  className="input mono"
                  placeholder="agent-cli-1"
                  value={agentKeyId}
                  onChange={(e) => setAgentKeyId(e.target.value)}
                />
                <input
                  className="input mono"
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
                      await loadDevices();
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
        )}
      </div>
    );
  }

  if (tab === "my-node") {
    return (
      <div>
        <div className="between" style={{ marginBottom: 14 }}>
          <h2 style={{ margin: 0 }}>My Node ({session.handle})</h2>
          <button className="btn btn-sm" onClick={() => void loadMyNode()}>Refresh</button>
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
              onInteract={async () => ({ status: 200, contentType: "application/json", body: "{}", sseChunks: [] })}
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
                  placeholder="Optional circles (comma-separated)"
                  value={editCircles}
                  onChange={(e) => setEditCircles(e.target.value)}
                />
              </div>
              <textarea
                className="textarea"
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
          <button className="btn btn-sm" onClick={() => void loadConnections()}>Refresh</button>
        </div>
        {error && <div className="card" style={{ borderColor: "var(--red)" }}>{error}</div>}

        {/* Pending Knocks with Visible Chain of Vouching */}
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

        {/* One-Time Invite Generator */}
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

        {/* Active Scoped AI Service Grants */}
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
                    onRefreshGrants();
                  }}
                >
                  Revoke Immediately
                </button>
              </div>
            ))
          )}
        </div>

        {/* Connected Peers */}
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
                  myu://{p.handle}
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

  // Updates feed
  return (
    <div>
      <div className="between" style={{ marginBottom: 14 }}>
        <h2 style={{ margin: 0 }}>Updates &amp; Pings</h2>
        <button className="btn btn-sm" onClick={() => void loadUpdates()}>Refresh</button>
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
