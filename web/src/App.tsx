import React, { useEffect, useState } from "react";
import {
  getAuthSession,
  interactNode,
  logoutSession,
  ownerRequest,
  visitNode,
} from "./bridge/client";
import { ApprovalModal, type PendingModal } from "./components/ApprovalModal";
import { OwnerPanels } from "./components/OwnerPanels";
import { StewardDrawer } from "./components/StewardDrawer";
import { TrustedChrome } from "./components/TrustedChrome";
import { ViewRenderer } from "./components/ViewRenderer";
import type {
  AuthSessionInfo,
  LinkEntry,
  Manifest,
  PeerRecord,
  PinnedNode,
  ScopedGrant,
  ViewResponse,
} from "./protocol/types";

type ActiveTab = "browse" | "my-node" | "connections" | "updates" | "settings";

export const App: React.FC = () => {
  const [tab, setTab] = useState<ActiveTab>("browse");
  const [address, setAddress] = useState("");
  const [stewardOpen, setStewardOpen] = useState(true);

  const [auth, setAuth] = useState<AuthSessionInfo>({
    authenticated: false,
    handle: "",
    displayName: "",
  });
  const [activeGrants, setActiveGrants] = useState<ScopedGrant[]>([]);
  const [connectedPeers, setConnectedPeers] = useState<PeerRecord[]>([]);
  const [pinnedNodes, setPinnedNodes] = useState<PinnedNode[]>([]);

  // Active visited node state
  const [manifest, setManifest] = useState<Manifest | null>(null);
  const [view, setView] = useState<ViewResponse | null>(null);
  const [identified, setIdentified] = useState(false);
  const [loading, setLoading] = useState(false);
  const [visitError, setVisitError] = useState("");
  const [allowedOriginsByNode, setAllowedOriginsByNode] = useState<Record<string, string[]>>({});
  const [pendingModal, setPendingModal] = useState<PendingModal | null>(null);

  const refreshRelationships = async (isAuthed?: boolean, homeHandle?: string) => {
    const authed = isAuthed ?? auth.authenticated;
    const h = homeHandle ?? auth.handle;
    if (!authed) return;
    try {
      const [gRes, pRes] = await Promise.all([
        ownerRequest<{ grants: ScopedGrant[] }>("GET", "/owner/grants"),
        ownerRequest<{ peers: PeerRecord[] }>("GET", "/owner/peers"),
      ]);
      setActiveGrants(gRes.grants ?? []);
      setConnectedPeers(pRes.peers ?? []);

      // Populate Pinned Nodes from own Home Node + /links.json automatically!
      const pins: PinnedNode[] = h ? [{ label: "My Home Node", handle: h }] : [];
      try {
        const linksDoc = await ownerRequest<{ body?: string }>("GET", "/owner/docs/links.json");
        if (linksDoc.body) {
          const entries = JSON.parse(linksDoc.body) as LinkEntry[];
          for (const e of entries) {
            if (!pins.some((p) => p.handle === e.handle)) {
              pins.push({ label: e.note || e.handle, handle: e.handle });
            }
          }
        }
      } catch {
        // /links.json optional
      }
      setPinnedNodes(pins);
    } catch {
      // ignore if offline
    }
  };

  const shouldAutoIdentify = (targetHandle: string): boolean => {
    if (!auth.authenticated) return false;
    const norm = targetHandle.trim().toLowerCase().replace(/^myu:\/\//, "").replace(/\/$/, "");
    if (!norm) return false;
    if (auth.handle && auth.handle.toLowerCase() === norm) return true;
    const now = Date.now();
    const hasActiveGrant = activeGrants.some((g) => {
      if ((g.handle ?? "").toLowerCase() !== norm) return false;
      if (g.expiresAt && !Number.isNaN(Date.parse(g.expiresAt)) && Date.parse(g.expiresAt) < now) {
        return false;
      }
      return true;
    });
    if (hasActiveGrant) return true;
    return connectedPeers.some(
      (p) => p.handle.toLowerCase() === norm && (p.tier !== "public" || (p.circles?.length ?? 0) > 0)
    );
  };

  useEffect(() => {
    void getAuthSession()
      .then(async (info) => {
        setAuth(info);
        if (info.handle) {
          setAddress(info.handle);
          setPinnedNodes([{ label: "My Home Node", handle: info.handle }]);
        }
        if (info.authenticated) {
          await refreshRelationships(true, info.handle);
        }
      })
      .catch((e) => setVisitError(String(e)));
  }, []);

  const navigateTo = async (target: string, forceIdentify?: boolean) => {
    setVisitError("");
    setTab("browse");
    const cleaned = target.trim();
    if (!cleaned) return;

    // Intra-node navigation (/view/...)
    if (cleaned.startsWith("/") && manifest) {
      setLoading(true);
      try {
        const sub = cleaned.replace(/^\/view\/?/, "");
        const res = await visitNode(manifest.handle, sub, forceIdentify ?? identified);
        setManifest(res.manifest);
        setView(res.view);
        setIdentified(res.identified);
      } catch (e) {
        setVisitError(String(e));
      } finally {
        setLoading(false);
      }
      return;
    }

    const handle = cleaned.replace(/^myu:\/\//i, "");
    setAddress(handle);
    setLoading(true);
    try {
      const shouldIdentify = forceIdentify ?? shouldAutoIdentify(handle);
      const res = await visitNode(handle, undefined, shouldIdentify);
      setManifest(res.manifest);
      setView(res.view);
      setIdentified(res.identified);
    } catch (e) {
      setManifest(null);
      setView(null);
      setVisitError(String(e));
    } finally {
      setLoading(false);
    }
  };

  const declaredOrigins = Array.from(
    new Set([
      ...(view?.externalOrigins ?? []),
      ...(view?.blocks ?? []).flatMap((b) => b.externalOrigins ?? []),
    ])
  );
  const currentAllowedOrigins = manifest ? allowedOriginsByNode[manifest.rootKey] ?? [] : [];
  const externalOriginsAllowed =
    declaredOrigins.length > 0 &&
    declaredOrigins.every((o) => currentAllowedOrigins.includes(o));

  return (
    <div className="app-shell">
      {/* Left Rail */}
      <aside className="left-rail">
        <div className="brand">
          <div className="brand-icon">M</div>
          <div>
            <h1>myu</h1>
            <span>{auth.handle || "Node Browser"}</span>
          </div>
        </div>

        <div>
          <div className="rail-group-title">Workspace</div>
          <button
            className={`rail-btn ${tab === "browse" ? "active" : ""}`}
            onClick={() => setTab("browse")}
          >
            <span>Browse Nodes</span>
          </button>
          <button
            className={`rail-btn ${tab === "my-node" ? "active" : ""}`}
            onClick={() => setTab("my-node")}
          >
            <span>My Node</span>
            <span className="badge badge-muted">Preview As</span>
          </button>
          <button
            className={`rail-btn ${tab === "connections" ? "active" : ""}`}
            onClick={() => setTab("connections")}
          >
            <span>Connections &amp; Trust</span>
          </button>
          <button
            className={`rail-btn ${tab === "updates" ? "active" : ""}`}
            onClick={() => setTab("updates")}
          >
            <span>Updates</span>
          </button>
          <button
            className={`rail-btn ${tab === "settings" ? "active" : ""}`}
            onClick={() => setTab("settings")}
          >
            <span>{auth.authenticated ? "Sessions & Keys" : "Sign In"}</span>
            {!auth.authenticated && <span className="badge badge-amber">Locked</span>}
          </button>
        </div>

        {pinnedNodes.length > 0 && (
          <div>
            <div className="rail-group-title">Pinned Nodes</div>
            {pinnedNodes.map((bm) => (
              <button
                key={bm.handle}
                className="rail-btn"
                onClick={() => void navigateTo(bm.handle)}
              >
                <span>{bm.label}</span>
                <span className="muted mono">{bm.handle}</span>
              </button>
            ))}
          </div>
        )}

        <div style={{ marginTop: "auto", display: "grid", gap: 8 }}>
          <button
            className="btn"
            style={{ width: "100%" }}
            onClick={() => setStewardOpen((o) => !o)}
          >
            {stewardOpen ? "Hide Steward Drawer" : "Open Steward Drawer"}
          </button>
          {auth.authenticated && (
            <button
              className="btn btn-sm"
              style={{ width: "100%" }}
              onClick={async () => {
                await logoutSession();
                setAuth((prev) => ({ ...prev, authenticated: false, sessionId: undefined }));
                setIdentified(false);
                setActiveGrants([]);
                setConnectedPeers([]);
              }}
            >
              Sign Out
            </button>
          )}
        </div>
      </aside>

      {/* Main Viewport Column */}
      <div className="main-col">
        <form
          className="address-bar"
          autoComplete="off"
          onSubmit={(e) => {
            e.preventDefault();
            void navigateTo(address);
          }}
        >
          <span className="muted mono">myu://</span>
          <input
            className="address-input"
            type="search"
            name="myu-address"
            autoComplete="off"
            data-1p-ignore="true"
            data-lpignore="true"
            data-bwignore="true"
            value={address}
            onChange={(e) => setAddress(e.target.value)}
            placeholder="alice.dev, bob@myu.social, or any myu handle"
          />
          <button type="submit" className="btn btn-primary" disabled={loading}>
            {loading ? "Loading..." : "Visit"}
          </button>
        </form>

        {tab === "browse" && (
          <TrustedChrome
            manifest={manifest}
            identified={identified}
            activeGrants={activeGrants}
            declaredExternalOrigins={declaredOrigins}
            externalOriginsAllowed={externalOriginsAllowed}
            onToggleIdentify={() => {
              if (!manifest) return;
              if (!auth.authenticated) {
                setTab("settings");
                return;
              }
              if (identified) {
                void navigateTo(manifest.handle, false);
              } else {
                setPendingModal({ kind: "identify", handle: manifest.handle });
              }
            }}
            onOpenKnock={() => {
              if (!manifest) return;
              if (!auth.authenticated) {
                setTab("settings");
                return;
              }
              setPendingModal({
                kind: "knock",
                handle: manifest.handle,
                endpoint: manifest.endpoint,
              });
            }}
            onAllowExternalOrigins={() => {
              if (!manifest || declaredOrigins.length === 0) return;
              if (externalOriginsAllowed) {
                setAllowedOriginsByNode((prev) => ({ ...prev, [manifest.rootKey]: [] }));
              } else {
                setPendingModal({
                  kind: "externalOrigins",
                  handle: manifest.handle,
                  origins: declaredOrigins,
                });
              }
            }}
          />
        )}

        <main className="viewport">
          {tab === "browse" ? (
            <>
              {visitError && (
                <div className="card" style={{ borderColor: "var(--red)" }}>
                  <strong>Unable to load node</strong>
                  <p className="muted" style={{ marginTop: 4 }}>{visitError}</p>
                </div>
              )}

              {!view && !visitError && (
                <div className="card">
                  <h3>Welcome to myu</h3>
                  <p className="muted">
                    Enter any handle above to browse anonymously directly from your browser.{" "}
                    {auth.authenticated ? (
                      <>
                        Signed in to <code className="mono">{auth.handle}</code> — identified visits
                        are signed automatically by your Home Node.
                      </>
                    ) : (
                      <>
                        <button
                          className="btn btn-sm btn-primary"
                          style={{ marginLeft: 6 }}
                          onClick={() => setTab("settings")}
                        >
                          Sign In to {auth.handle || "Home Node"}
                        </button>
                      </>
                    )}
                  </p>
                </div>
              )}

              {view && manifest && (
                <ViewRenderer
                  manifest={manifest}
                  view={view}
                  identified={identified}
                  allowedExternalOrigins={currentAllowedOrigins}
                  onNavigate={(target) => void navigateTo(target)}
                  onInteract={(payload, streamSse) =>
                    interactNode(manifest.endpoint, payload, identified, Boolean(streamSse))
                  }
                  onRequestIdentify={() => {
                    if (!auth.authenticated) {
                      setTab("settings");
                      return;
                    }
                    setPendingModal({ kind: "identify", handle: manifest.handle });
                  }}
                  onRequestGrant={({ path, reason, expires }) => {
                    if (!auth.authenticated) {
                      setTab("settings");
                      return;
                    }
                    setPendingModal({
                      kind: "grant",
                      handle: manifest.handle,
                      rootKey: manifest.rootKey,
                      path,
                      reason: reason ?? "",
                      expires,
                    });
                  }}
                />
              )}
            </>
          ) : (
            <OwnerPanels
              tab={tab}
              auth={auth}
              onAuthChanged={(next) => {
                setAuth(next);
                if (next.authenticated) {
                  void refreshRelationships(true, next.handle);
                }
              }}
              onNavigateNode={(h) => void navigateTo(h)}
              onRefreshRelationships={() => void refreshRelationships()}
            />
          )}
        </main>
      </div>

      {/* Collapsible Steward Drawer */}
      <StewardDrawer
        open={stewardOpen}
        ownerConfigured={auth.authenticated}
        onClose={() => setStewardOpen(false)}
      />

      {/* Native Anti-Spoofing Permission Modals */}
      <ApprovalModal
        modal={pendingModal}
        onCancel={() => setPendingModal(null)}
        onConfirmIdentify={() => {
          const target = pendingModal?.kind === "identify" ? pendingModal.handle : "";
          setPendingModal(null);
          if (target) void navigateTo(target, true);
        }}
        onConfirmGrant={async (path, expires) => {
          if (pendingModal?.kind !== "grant") return;
          const { handle, rootKey } = pendingModal;
          setPendingModal(null);
          try {
            await ownerRequest("POST", "/owner/grants", {
              handle,
              rootKey,
              path,
              expiresAt: expires ?? "",
            });
            await refreshRelationships();
            await navigateTo(handle, true);
          } catch (e) {
            setVisitError(String(e));
          }
        }}
        onConfirmKnock={async (note) => {
          if (pendingModal?.kind !== "knock") return;
          const { endpoint } = pendingModal;
          setPendingModal(null);
          try {
            await interactNode(endpoint, { type: "knock", note }, true, false);
          } catch (e) {
            setVisitError(String(e));
          }
        }}
        onConfirmExternalOrigins={() => {
          if (pendingModal?.kind !== "externalOrigins" || !manifest) return;
          const origins = pendingModal.origins;
          setPendingModal(null);
          setAllowedOriginsByNode((prev) => ({ ...prev, [manifest.rootKey]: origins }));
        }}
      />
    </div>
  );
};
