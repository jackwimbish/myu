import React, { useEffect, useState } from "react";
import {
  enrollDeviceWithHomeNode,
  getDeviceIdentity,
  getHomeNodeConfig,
  interactNode,
  ownerRequest,
  visitNode,
} from "./bridge/client";
import { ApprovalModal, type PendingModal } from "./components/ApprovalModal";
import { OwnerPanels } from "./components/OwnerPanels";
import { StewardDrawer } from "./components/StewardDrawer";
import { TrustedChrome } from "./components/TrustedChrome";
import { ViewRenderer } from "./components/ViewRenderer";
import type {
  DeviceIdentity,
  HomeNodeSession,
  Manifest,
  PeerRecord,
  ScopedGrant,
  ViewResponse,
} from "./protocol/types";

type ActiveTab = "browse" | "my-node" | "connections" | "updates" | "settings";

const DEFAULT_BOOKMARKS = [
  { label: "Local Home Node", handle: "localhost:8080" },
  { label: "Book Curator AI", handle: "localhost:8090" },
];

export const App: React.FC = () => {
  const [tab, setTab] = useState<ActiveTab>("browse");
  const [address, setAddress] = useState("localhost:8090");
  const [stewardOpen, setStewardOpen] = useState(true);

  const [session, setSession] = useState<HomeNodeSession>({
    handle: "",
    baseUrl: "",
    ownerToken: "",
    allowLocalHttp: false,
    pinnedNodes: DEFAULT_BOOKMARKS,
  });
  const [deviceIdentity, setDeviceIdentity] = useState<DeviceIdentity | null>(null);
  const [activeGrants, setActiveGrants] = useState<ScopedGrant[]>([]);
  const [connectedPeers, setConnectedPeers] = useState<PeerRecord[]>([]);

  // Active visited external node state
  const [manifest, setManifest] = useState<Manifest | null>(null);
  const [view, setView] = useState<ViewResponse | null>(null);
  const [identified, setIdentified] = useState(false);
  const [loading, setLoading] = useState(false);
  const [visitError, setVisitError] = useState("");
  const [allowedOriginsByNode, setAllowedOriginsByNode] = useState<Record<string, string[]>>({});
  const [pendingModal, setPendingModal] = useState<PendingModal | null>(null);

  const refreshRelationships = async (tok?: string) => {
    if (!(tok ?? session.ownerToken)) return;
    try {
      const [gRes, pRes] = await Promise.all([
        ownerRequest<{ grants: ScopedGrant[] }>("GET", "/owner/grants"),
        ownerRequest<{ peers: PeerRecord[] }>("GET", "/owner/peers"),
      ]);
      setActiveGrants(gRes.grants ?? []);
      setConnectedPeers(pRes.peers ?? []);
    } catch {
      // ignore if home node offline
    }
  };

  const shouldAutoIdentify = (targetHandle: string): boolean => {
    if (!session.ownerToken) return false;
    const norm = targetHandle.trim().toLowerCase().replace(/^myu:\/\//, "").replace(/\/$/, "");
    if (!norm) return false;
    if (session.handle && session.handle.toLowerCase() === norm) return true;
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
    void getDeviceIdentity().then(setDeviceIdentity);
    void getHomeNodeConfig().then(async (cfg) => {
      setSession(cfg);
      if (cfg.ownerToken) {
        // Automatically ensure desktop-1 is enrolled on the Home Node from ~/.myu/desktop.json.
        await enrollDeviceWithHomeNode().catch(() => {});
        await refreshRelationships(cfg.ownerToken);
      }
    });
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
      // Auto-identify to own Home Node, connected peers, and nodes with active grants; anonymous by default otherwise.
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
            <span>Progressive-Trust Browser</span>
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
            <span>Devices &amp; Keys</span>
          </button>
        </div>

        <div>
          <div className="rail-group-title">Pinned Nodes</div>
          {(session.pinnedNodes && session.pinnedNodes.length > 0
            ? session.pinnedNodes
            : DEFAULT_BOOKMARKS
          ).map((bm) => (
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

        <div style={{ marginTop: "auto" }}>
          <button
            className="btn"
            style={{ width: "100%" }}
            onClick={() => setStewardOpen((o) => !o)}
          >
            {stewardOpen ? "Hide Steward Drawer" : "Open Steward Drawer"}
          </button>
        </div>
      </aside>

      {/* Main Viewport Column */}
      <div className="main-col">
        <form
          className="address-bar"
          onSubmit={(e) => {
            e.preventDefault();
            void navigateTo(address);
          }}
        >
          <span className="muted mono">myu://</span>
          <input
            className="address-input"
            value={address}
            onChange={(e) => setAddress(e.target.value)}
            placeholder="jack.dev, alice@myu.social, or localhost:8090"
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
              if (identified) {
                void navigateTo(manifest.handle, false);
              } else {
                setPendingModal({ kind: "identify", handle: manifest.handle });
              }
            }}
            onOpenKnock={() => {
              if (!manifest) return;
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
                  {visitError.includes("not found in manifest") && (
                    <div style={{ marginTop: 10 }}>
                      <button
                        className="btn btn-sm btn-primary"
                        onClick={() => setTab("settings")}
                      >
                        Open Devices &amp; Keys to Reload Config
                      </button>
                    </div>
                  )}
                </div>
              )}

              {!view && !visitError && (
                <div className="card">
                  <h3>Welcome to myu</h3>
                  <p className="muted">
                    Enter any handle above (like <code>alice.dev</code> or{" "}
                    <code>localhost:8090</code>) to visit anonymously by default. Your Home Node
                    is configured via <code>{session.configPath || "~/.myu/desktop.json"}</code>.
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
                  onRequestIdentify={() =>
                    setPendingModal({ kind: "identify", handle: manifest.handle })
                  }
                  onRequestGrant={({ path, reason, expires }) =>
                    setPendingModal({
                      kind: "grant",
                      handle: manifest.handle,
                      rootKey: manifest.rootKey,
                      path,
                      reason: reason ?? "",
                      expires,
                    })
                  }
                />
              )}
            </>
          ) : (
            <OwnerPanels
              tab={tab}
              session={session}
              deviceIdentity={deviceIdentity}
              onSessionSaved={(s) => {
                setSession(s);
                void refreshRelationships(s.ownerToken);
              }}
              onNavigateNode={(h) => void navigateTo(h)}
              onRefreshGrants={() => void refreshRelationships()}
            />
          )}
        </main>
      </div>

      {/* Collapsible Steward Drawer */}
      <StewardDrawer
        open={stewardOpen}
        ownerConfigured={Boolean(session.ownerToken)}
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
            // Automatically identify to this node so it knows which Home Node to fetch the granted path from.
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
