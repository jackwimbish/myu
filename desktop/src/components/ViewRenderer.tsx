import React, { useEffect, useRef, useState } from "react";
import type { Block, InteractResult, Manifest, ViewResponse } from "../protocol/types";
import { registerSandboxView } from "../bridge/client";

interface ViewRendererProps {
  manifest: Manifest | null;
  view: ViewResponse;
  identified: boolean;
  allowedExternalOrigins: string[];
  onNavigate: (target: string) => void;
  onInteract: (payload: Record<string, unknown>, streamSse?: boolean) => Promise<InteractResult>;
  onRequestIdentify: () => void;
  onRequestGrant: (args: { path: string; reason?: string; expires?: string }) => void;
}

const PROMPT_COOLDOWN_MS = 3000;

/**
 * Sandboxed iframe wrapper implementing the strict 4-method postMessage bridge
 * (navigate, interact, requestIdentify, requestGrant) with cooldown rate-limiting
 * and real HTTP CSP via Tauri's `myu-sandbox://` custom protocol handler.
 */
const SandboxedFrame: React.FC<{
  viewId: string;
  html: string;
  height: number;
  nodeEndpoint: string;
  identified: boolean;
  allowedExternalOrigins: string[];
  onNavigate: (target: string) => void;
  onInteract: (payload: Record<string, unknown>, streamSse?: boolean) => Promise<InteractResult>;
  onRequestIdentify: () => void;
  onRequestGrant: (args: { path: string; reason?: string; expires?: string }) => void;
}> = ({
  viewId,
  html,
  height,
  nodeEndpoint,
  identified,
  allowedExternalOrigins,
  onNavigate,
  onInteract,
  onRequestIdentify,
  onRequestGrant,
}) => {
  const iframeRef = useRef<HTMLIFrameElement | null>(null);
  const lastPromptAtRef = useRef<number>(0);
  const [sandboxUrl, setSandboxUrl] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    registerSandboxView(viewId, html, nodeEndpoint, identified, allowedExternalOrigins)
      .then((url) => {
        if (active) setSandboxUrl(url);
      })
      .catch(() => {
        if (active) setSandboxUrl(null);
      });
    return () => {
      active = false;
    };
  }, [viewId, html, nodeEndpoint, identified, allowedExternalOrigins]);

  useEffect(() => {
    const handler = async (ev: MessageEvent) => {
      if (!iframeRef.current || ev.source !== iframeRef.current.contentWindow) return;
      const msg = ev.data as { id?: string; method?: string; args?: Record<string, unknown> } | null;
      if (!msg || typeof msg.method !== "string") return;

      const reply = (result: unknown, error?: string) => {
        if (msg.id) {
          iframeRef.current?.contentWindow?.postMessage(
            { id: msg.id, result, error },
            "*"
          );
        }
      };

      const checkPromptRateLimit = (): boolean => {
        const now = Date.now();
        if (now - lastPromptAtRef.current < PROMPT_COOLDOWN_MS) {
          reply(null, "rate-limited: permission prompts require user activation and cooldown");
          return false;
        }
        lastPromptAtRef.current = now;
        return true;
      };

      switch (msg.method) {
        case "navigate": {
          const target = String(msg.args?.target ?? "");
          if (target) onNavigate(target);
          reply({ ok: true });
          break;
        }
        case "interact": {
          try {
            const payload = (msg.args ?? {}) as Record<string, unknown>;
            const res = await onInteract(payload, Boolean(payload.stream));
            reply(res);
          } catch (e) {
            reply(null, String(e));
          }
          break;
        }
        case "requestIdentify": {
          if (!checkPromptRateLimit()) return;
          onRequestIdentify();
          reply({ prompted: true });
          break;
        }
        case "requestGrant": {
          if (!checkPromptRateLimit()) return;
          const path = String(msg.args?.path ?? "");
          if (!path) {
            reply(null, "path required");
            return;
          }
          onRequestGrant({
            path,
            reason: typeof msg.args?.reason === "string" ? msg.args.reason : undefined,
            expires: typeof msg.args?.expires === "string" ? msg.args.expires : undefined,
          });
          reply({ prompted: true });
          break;
        }
        default:
          reply(null, `unsupported bridge method: ${msg.method}`);
      }
    };

    window.addEventListener("message", handler);
    return () => window.removeEventListener("message", handler);
  }, [onNavigate, onInteract, onRequestIdentify, onRequestGrant]);

  if (sandboxUrl) {
    return (
      <iframe
        ref={iframeRef}
        title={`sandbox-${viewId}`}
        className="sandbox-frame"
        style={{ height }}
        sandbox="allow-scripts"
        src={sandboxUrl}
      />
    );
  }

  return (
    <iframe
      ref={iframeRef}
      title={`sandbox-${viewId}`}
      className="sandbox-frame"
      style={{ height }}
      sandbox="allow-scripts"
      srcDoc={html}
    />
  );
};

export const ViewRenderer: React.FC<ViewRendererProps> = ({
  manifest,
  view,
  identified,
  allowedExternalOrigins,
  onNavigate,
  onInteract,
  onRequestIdentify,
  onRequestGrant,
}) => {
  const [chatText, setChatText] = useState("");
  const [chatLog, setChatLog] = useState<string[]>([]);
  const [actionOutput, setActionOutput] = useState<string>("");
  const [actionInput, setActionInput] = useState<string>("{}");

  const nodeEndpoint = manifest?.endpoint ?? "";

  if (view.mode === "sandbox" && view.html) {
    return (
      <SandboxedFrame
        viewId={`full-${(manifest?.handle ?? "node").replace(/[^a-z0-9]/gi, "-")}`}
        html={view.html}
        height={640}
        nodeEndpoint={nodeEndpoint}
        identified={identified}
        allowedExternalOrigins={allowedExternalOrigins}
        onNavigate={onNavigate}
        onInteract={onInteract}
        onRequestIdentify={onRequestIdentify}
        onRequestGrant={onRequestGrant}
      />
    );
  }

  const renderBlock = (b: Block, idx: number) => {
    switch (b.type) {
      case "Hero":
        return (
          <section key={idx} className="hero-block">
            <h2>{b.heading || view.title}</h2>
            {b.subtitle && <p>{b.subtitle}</p>}
          </section>
        );

      case "Markdown":
        return (
          <article key={idx} className="card">
            <pre className="pre-wrap">{b.body}</pre>
          </article>
        );

      case "Card":
        return (
          <article key={idx} className="card">
            {b.heading && <h3>{b.heading}</h3>}
            {b.body && <pre className="pre-wrap">{b.body}</pre>}
          </article>
        );

      case "Feed":
        return (
          <section key={idx}>
            {(b.items ?? []).map((item) => (
              <article key={item.path} className="card">
                <div className="between" style={{ marginBottom: 6 }}>
                  <span className="mono muted">{item.path}</span>
                  <span className="badge badge-muted">rev {item.rev}</span>
                </div>
                <pre className="pre-wrap">{item.body}</pre>
              </article>
            ))}
          </section>
        );

      case "NodeLinks":
        return (
          <section key={idx} className="card">
            <h4>Recommended Nodes</h4>
            {!b.links || b.links.length === 0 ? (
              <p className="muted">No links shared at your current trust tier.</p>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                {b.links.map((lnk) => (
                  <div key={lnk.handle} className="between">
                    <div>
                      <button
                        className="btn btn-sm"
                        onClick={() => onNavigate(`myu://${lnk.handle}`)}
                      >
                        myu://{lnk.handle}
                      </button>{" "}
                      <span className={`badge ${lnk.kind === "agent" ? "badge-blue" : "badge-green"}`}>
                        {lnk.kind}
                      </span>
                      {lnk.note && <span className="muted" style={{ marginLeft: 8 }}>{lnk.note}</span>}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>
        );

      case "Button":
        return (
          <div key={idx} style={{ marginBottom: 12 }}>
            <button
              className="btn btn-primary"
              onClick={() => {
                if (b.target) onNavigate(b.target);
              }}
            >
              {b.label || "Open"}
            </button>
          </div>
        );

      case "Chat":
        return (
          <section key={idx} className="card">
            <h4>{b.heading || "Chat"}</h4>
            {chatLog.length > 0 && (
              <div className="diff-box">{chatLog.join("\n")}</div>
            )}
            <div className="row">
              <input
                className="input"
                style={{ flex: 1 }}
                placeholder="Write a message..."
                value={chatText}
                onChange={(e) => setChatText(e.target.value)}
              />
              <button
                className="btn btn-primary"
                onClick={async () => {
                  if (!chatText.trim()) return;
                  const text = chatText;
                  setChatText("");
                  setChatLog((prev) => [...prev, `You: ${text}`]);
                  try {
                    const res = await onInteract({ type: "message", text }, manifest?.kind === "agent");
                    const reply = res.sseChunks.length > 0 ? res.sseChunks.join(" ") : res.body;
                    setChatLog((prev) => [...prev, `${manifest?.displayName || "Node"}: ${reply}`]);
                  } catch (e) {
                    setChatLog((prev) => [...prev, `Error: ${String(e)}`]);
                  }
                }}
              >
                Send
              </button>
            </div>
          </section>
        );

      case "ActionForm":
        return (
          <section key={idx} className="card">
            <h4>Action: <code className="mono">{b.action}</code></h4>
            <textarea
              className="textarea"
              value={actionInput}
              onChange={(e) => setActionInput(e.target.value)}
            />
            <div className="row" style={{ marginTop: 8 }}>
              <button
                className="btn btn-primary"
                onClick={async () => {
                  try {
                    const input = JSON.parse(actionInput || "{}");
                    const res = await onInteract(
                      { type: "action", name: b.action, input },
                      true
                    );
                    setActionOutput(
                      res.sseChunks.length > 0 ? res.sseChunks.join("\n") : res.body
                    );
                  } catch (e) {
                    setActionOutput(`Error: ${String(e)}`);
                  }
                }}
              >
                Run Action (SSE)
              </button>
            </div>
            {actionOutput && <div className="diff-box">{actionOutput}</div>}
          </section>
        );

      case "Widget":
        return (
          <section key={idx} className="card">
            <div className="between" style={{ marginBottom: 8 }}>
              <span className="badge badge-blue">Sandboxed Widget</span>
              <span className="muted">Origin-isolated iframe · 4-method bridge</span>
            </div>
            <SandboxedFrame
              viewId={`widget-${(manifest?.handle ?? "node").replace(/[^a-z0-9]/gi, "-")}-${idx}`}
              html={b.html ?? ""}
              height={b.height ?? 240}
              nodeEndpoint={nodeEndpoint}
              identified={identified}
              allowedExternalOrigins={allowedExternalOrigins}
              onNavigate={onNavigate}
              onInteract={onInteract}
              onRequestIdentify={onRequestIdentify}
              onRequestGrant={onRequestGrant}
            />
          </section>
        );

      default:
        return (
          <article key={idx} className="card">
            <span className="badge badge-muted">{b.type}</span>
            {b.body && <pre className="pre-wrap">{b.body}</pre>}
          </article>
        );
    }
  };

  return (
    <div>
      {(view.blocks ?? []).map((b, i) => renderBlock(b, i))}

      {manifest?.kind === "agent" && manifest.capabilities && manifest.capabilities.length > 0 && (
        <section className="card">
          <h4>Advertised Capabilities</h4>
          {manifest.capabilities.map((cap) => (
            <div key={cap.name} className="between" style={{ padding: "8px 0", borderBottom: "1px solid var(--border)" }}>
              <div>
                <strong className="mono">{cap.name}</strong>
                <div className="muted">{cap.description}</div>
              </div>
              <button
                className="btn btn-sm btn-primary"
                onClick={async () => {
                  try {
                    const res = await onInteract(
                      { type: "action", name: cap.name, input: {} },
                      true
                    );
                    setActionOutput(
                      res.sseChunks.length > 0 ? res.sseChunks.join("\n") : res.body
                    );
                  } catch (e) {
                    setActionOutput(`Error: ${String(e)}`);
                  }
                }}
              >
                Invoke (SSE)
              </button>
            </div>
          ))}
          {actionOutput && <div className="diff-box">{actionOutput}</div>}
        </section>
      )}
    </div>
  );
};
