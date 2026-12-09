import React, { useEffect, useRef, useState } from "react";
import {
  getAuthSession,
  interactNode,
  logoutSession,
  ownerRequest,
  subscribeOwnerEvents,
  visitNode,
  type OwnerLiveEvent,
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
  const [pendingInvite, setPendingInvite] = useState<{ handle: string; token: string } | null>(null);
  const [inviteStatus, setInviteStatus] = useState("");

  // Live SSE event stream state (GET /owner/events)
  const [liveConnected, setLiveConnected] = useState(false);
  const [liveToast, setLiveToast] = useState<OwnerLiveEvent | null>(null);
  const [unreadKnocks, setUnreadKnocks] = useState(0);
  const [unreadUpdates, setUnreadUpdates] = useState(0);
  const [unreadProposals, setUnreadProposals] = useState(0);
  const [docsTick, setDocsTick] = useState(0);
  const [connectionsTick, setConnectionsTick] = useState(0);
  const [updatesTick, setUpdatesTick] = useState(0);
  const [proposalsTick, setProposalsTick] = useState(0);
  const tabRef = useRef<ActiveTab>(tab);
  const stewardOpenRef = useRef<boolean>(stewardOpen);
  tabRef.current = tab;
  stewardOpenRef.current = stewardOpen;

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

  const normalizeInputHandle = (raw: string): string => {
    const cleaned = raw.trim();
    if (!cleaned) return "";
    if (/^https?:\/\//i.test(cleaned)) {
      try {
        const u = new URL(cleaned);
        return u.host.toLowerCase();
      } catch {
        // fall through
      }
    }
    return cleaned.replace(/^myu:\/\//i, "").replace(/\/+$/, "");
  };

  const syncUrlVisit = (handle: string, keepInvite?: string) => {
    if (typeof window === "undefined") return;
    const url = new URL(window.location.href);
    if (handle) {
      url.searchParams.set("visit", handle);
    } else {
      url.searchParams.delete("visit");
    }
    if (keepInvite) {
      url.searchParams.set("invite", keepInvite);
    } else {
      url.searchParams.delete("invite");
    }
    window.history.replaceState(null, "", url.pathname + url.search);
  };

  useEffect(() => {
    const params =
      typeof window !== "undefined" ? new URLSearchParams(window.location.search) : new URLSearchParams();
    const deepVisit = normalizeInputHandle(params.get("visit") ?? "");
    const deepInvite = (params.get("invite") ?? "").trim();

    void getAuthSession()
      .then(async (info) => {
        setAuth(info);
        if (info.handle) {
          setAddress(deepVisit || info.handle);
          setPinnedNodes([{ label: "My Home Node", handle: info.handle }]);
        }
        if (info.authenticated) {
          await refreshRelationships(true, info.handle);
        }
        const initialTarget = deepVisit || (deepInvite ? info.handle : "");
        if (initialTarget) {
          setLoading(true);
          try {
            const autoId = info.authenticated && info.handle.toLowerCase() === initialTarget.toLowerCase();
            const res = await visitNode(initialTarget, undefined, autoId, info.authenticated);
            setManifest(res.manifest);
            setView(res.view);
            setIdentified(res.identified);
            if (deepInvite) {
              if (info.authenticated) {
                setPendingModal({
                  kind: "claimInvite",
                  handle: res.manifest.handle,
                  endpoint: res.manifest.endpoint,
                  token: deepInvite,
                });
              } else {
                setPendingInvite({ handle: res.manifest.handle, token: deepInvite });
              }
            }
          } catch (e) {
            setVisitError(String(e));
          } finally {
            setLoading(false);
          }
        }
      })
      .catch((e) => setVisitError(String(e)));
  }, []);

  useEffect(() => {
    if (!auth.authenticated) {
      setLiveConnected(false);
      return;
    }
    let toastTimer: ReturnType<typeof setTimeout> | undefined;
    const unsubscribe = subscribeOwnerEvents(
      (ev) => {
        if (ev.type === "knock" || ev.type === "peer_changed") {
          setConnectionsTick((n) => n + 1);
          void refreshRelationships(true, auth.handle);
          if (ev.type === "knock" && tabRef.current !== "connections") {
            setUnreadKnocks((n) => n + 1);
          }
        }
        if (ev.type === "ping" || ev.type === "message" || ev.type === "knock") {
          setUpdatesTick((n) => n + 1);
          if ((ev.type === "ping" || ev.type === "message") && tabRef.current !== "updates") {
            setUnreadUpdates((n) => n + 1);
          }
        }
        if (ev.type === "proposal") {
          setProposalsTick((n) => n + 1);
          if (!stewardOpenRef.current) {
            setUnreadProposals((n) => n + 1);
          }
        }
        if (ev.type === "doc_changed") {
          setDocsTick((n) => n + 1);
        }
        if (ev.type === "knock" || ev.type === "message" || ev.type === "ping" || ev.type === "proposal") {
          setLiveToast(ev);
          if (toastTimer) clearTimeout(toastTimer);
          toastTimer = setTimeout(() => setLiveToast(null), 6000);
        }
      },
      (connected) => setLiveConnected(connected)
    );
    return () => {
      if (toastTimer) clearTimeout(toastTimer);
      unsubscribe();
    };
  }, [auth.authenticated, auth.handle]);

  const navigateTo = async (target: string, forceIdentify?: boolean, authedOverride?: boolean) => {
    const isAuthed = authedOverride ?? auth.authenticated;
    setVisitError("");
    setInviteStatus("");
    setTab("browse");
    const cleaned = target.trim();
    if (!cleaned) return;

    // Intra-node navigation (/view/...)
    if (cleaned.startsWith("/") && manifest) {
      setLoading(true);
      try {
        const sub = cleaned.replace(/^\/view\/?/, "");
        const res = await visitNode(manifest.handle, sub, forceIdentify ?? identified, isAuthed);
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

    const handle = normalizeInputHandle(cleaned);
    setAddress(handle);
    syncUrlVisit(handle);
    setLoading(true);
    try {
      const shouldIdentify = forceIdentify ?? shouldAutoIdentify(handle);
      const res = await visitNode(handle, undefined, shouldIdentify, isAuthed);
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
            onClick={() => {
              setTab("connections");
              setUnreadKnocks(0);
            }}
          >
            <span>Connections &amp; Trust</span>
            {unreadKnocks > 0 && <span className="badge badge-green">{unreadKnocks}</span>}
          </button>
          <button
            className={`rail-btn ${tab === "updates" ? "active" : ""}`}
            onClick={() => {
              setTab("updates");
              setUnreadUpdates(0);
            }}
          >
            <span>Updates</span>
            {unreadUpdates > 0 && <span className="badge badge-blue">{unreadUpdates}</span>}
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
          {auth.authenticated && (
            <div className="between" style={{ fontSize: 12, padding: "0 4px" }}>
              <span className="muted">Event Stream</span>
              <span className={`badge ${liveConnected ? "badge-green" : "badge-muted"}`}>
                {liveConnected ? "Live" : "Reconnecting"}
              </span>
            </div>
          )}
          <button
            className="btn"
            style={{ width: "100%" }}
            onClick={() => {
              setStewardOpen((o) => {
                if (!o) setUnreadProposals(0);
                return !o;
              });
            }}
          >
            {stewardOpen ? "Hide Steward Drawer" : "Open Steward Drawer"}
            {!stewardOpen && unreadProposals > 0 ? ` (${unreadProposals})` : ""}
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
          <span className="muted mono">node</span>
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
            placeholder="alice.dev, bob@myu.social, or an HTTPS node URL"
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
          {liveToast && (
            <div
              className="card between"
              style={{ borderColor: "var(--accent)", cursor: "pointer" }}
              onClick={() => {
                const kind = liveToast.type;
                setLiveToast(null);
                if (kind === "knock") {
                  setTab("connections");
                  setUnreadKnocks(0);
                } else if (kind === "proposal") {
                  setStewardOpen(true);
                  setUnreadProposals(0);
                } else {
                  setTab("updates");
                  setUnreadUpdates(0);
                }
              }}
            >
              <div>
                <span className="badge badge-green" style={{ marginRight: 8 }}>
                  Live · {liveToast.type}
                </span>
                <strong>{liveToast.summary}</strong>
              </div>
              <button
                className="btn btn-sm"
                onClick={(e) => {
                  e.stopPropagation();
                  setLiveToast(null);
                }}
              >
                Dismiss
              </button>
            </div>
          )}
          {tab === "browse" ? (
            <>
              {pendingInvite && !auth.authenticated && (
                <div className="card" style={{ borderColor: "var(--accent)" }}>
                  <strong>Pending invite from {pendingInvite.handle}</strong>
                  <p className="muted" style={{ marginTop: 4 }}>
                    Sign in to your Home Node to claim this one-time invite and connect.
                  </p>
                  <button
                    className="btn btn-sm btn-primary"
                    style={{ marginTop: 8 }}
                    onClick={() => setTab("settings")}
                  >
                    Sign In to Claim Invite
                  </button>
                </div>
              )}

              {inviteStatus && (
                <div className="card" style={{ borderColor: "var(--accent)" }}>
                  <strong>{inviteStatus}</strong>
                </div>
              )}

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
                    interactNode(manifest.endpoint, payload, identified, Boolean(streamSse), auth.authenticated)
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
              docsTick={docsTick}
              connectionsTick={connectionsTick}
              updatesTick={updatesTick}
              onAuthChanged={(next) => {
                setAuth(next);
                if (next.authenticated) {
                  void refreshRelationships(true, next.handle);
                  if (pendingInvite && manifest && manifest.handle.toLowerCase() === pendingInvite.handle.toLowerCase()) {
                    const inv = pendingInvite;
                    setPendingInvite(null);
                    setTab("browse");
                    setPendingModal({
                      kind: "claimInvite",
                      handle: manifest.handle,
                      endpoint: manifest.endpoint,
                      token: inv.token,
                    });
                  }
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
        proposalsTick={proposalsTick}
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
        onConfirmClaimInvite={async (token) => {
          if (pendingModal?.kind !== "claimInvite") return;
          const { handle, endpoint } = pendingModal;
          setPendingModal(null);
          try {
            const res = await interactNode(endpoint, { type: "claim_invite", token }, true, false, true);
            syncUrlVisit(handle);
            if (res.status >= 300) {
              setVisitError(`Failed to claim invite (${res.status}): ${res.body}`);
              return;
            }
            setInviteStatus(`Invite from ${handle} claimed — reloading identified view.`);
            await refreshRelationships();
            await navigateTo(handle, true, true);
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
