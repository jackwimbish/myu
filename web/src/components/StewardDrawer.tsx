import React, { useEffect, useState } from "react";
import { ownerRequest } from "../bridge/client";
import type { StewardProposal } from "../protocol/types";

interface StewardDrawerProps {
  open: boolean;
  ownerConfigured: boolean;
  proposalsTick?: number;
  onClose: () => void;
}

/**
 * Collapsible personal Steward drawer connected to the Home-Node hosted Steward.
 * Renders deterministic 1-click Approval Cards directly from exact structured args & diff.
 */
export const StewardDrawer: React.FC<StewardDrawerProps> = ({
  open,
  ownerConfigured,
  proposalsTick = 0,
  onClose,
}) => {
  const [prompt, setPrompt] = useState("");
  const [messages, setMessages] = useState<Array<{ role: string; text: string }>>([]);
  const [proposals, setProposals] = useState<StewardProposal[]>([]);
  const [busy, setBusy] = useState(false);

  const loadProposals = async () => {
    if (!ownerConfigured) return;
    try {
      const res = await ownerRequest<{ proposals: StewardProposal[] }>(
        "GET",
        "/owner/steward/proposals"
      );
      setProposals(res.proposals ?? []);
    } catch {
      // Ignore if home node not connected yet
    }
  };

  useEffect(() => {
    if (open && ownerConfigured) void loadProposals();
  }, [open, ownerConfigured, proposalsTick]);

  if (!open) return null;

  const sendSteward = async (intent?: string, args?: Record<string, unknown>) => {
    if (!ownerConfigured) {
      setMessages((m) => [
        ...m,
        { role: "system", text: "Connect your Home Node token in Settings first." },
      ]);
      return;
    }
    setBusy(true);
    try {
      const text = prompt.trim();
      if (text && !intent) {
        setMessages((m) => [...m, { role: "you", text }]);
        setPrompt("");
      }
      const res = await ownerRequest<Record<string, unknown>>("POST", "/owner/steward/chat", {
        prompt: text,
        intent,
        args,
      });
      if (typeof res.reply === "string") {
        setMessages((m) => [...m, { role: "steward", text: res.reply as string }]);
      } else if (res.requiresApproval) {
        setMessages((m) => [
          ...m,
          { role: "steward", text: "Created a 1-click approval card below. Review the exact diff to apply." },
        ]);
        await loadProposals();
      } else if (res.autoApplied) {
        setMessages((m) => [
          ...m,
          { role: "steward", text: "Draft saved under /private/ (versioned & reversible)." },
        ]);
      }
    } catch (e) {
      setMessages((m) => [...m, { role: "error", text: String(e) }]);
    } finally {
      setBusy(false);
    }
  };

  const pending = proposals.filter((p) => p.status === "pending");

  return (
    <aside className="steward-drawer" aria-label="Steward drawer">
      <div className="steward-header">
        <div>
          <strong>Personal Steward</strong>
          <div className="muted">Home-node hosted · deterministic guardrails</div>
        </div>
        <button className="btn btn-sm" onClick={onClose}>Close</button>
      </div>

      <div className="steward-body">
        <div className="row">
          <button
            className="btn btn-sm"
            disabled={busy}
            onClick={() => void sendSteward("summarize_knocks")}
          >
            Summarize Knocks (Read-Only)
          </button>
          <button
            className="btn btn-sm"
            disabled={busy}
            onClick={() =>
              void sendSteward("draft_private", {
                path: "/private/scratchpad.md",
                body: prompt || "# Scratchpad\n\nNotes drafted by Steward.",
              })
            }
          >
            Auto-Draft /private/
          </button>
        </div>

        {/* Deterministic 1-Click Approval Cards */}
        {pending.length > 0 && (
          <div>
            <div className="rail-group-title" style={{ padding: 0 }}>
              Pending Owner Approvals ({pending.length})
            </div>
            {pending.map((p) => (
              <div key={p.id} className="card" style={{ borderColor: "var(--amber)", padding: 12 }}>
                <div className="between">
                  <span className="badge badge-amber">{p.action}</span>
                  <span className="muted mono">{p.id.slice(0, 10)}</span>
                </div>
                <div style={{ fontWeight: 600, fontSize: 13, marginTop: 6 }}>{p.summary}</div>
                <div className="diff-box">{p.diff}</div>
                <div className="row">
                  <button
                    className="btn btn-sm btn-primary"
                    onClick={async () => {
                      await ownerRequest("POST", `/owner/steward/proposals/${p.id}`, {
                        decision: "approved",
                      });
                      await loadProposals();
                    }}
                  >
                    Approve &amp; Apply
                  </button>
                  <button
                    className="btn btn-sm btn-danger"
                    onClick={async () => {
                      await ownerRequest("POST", `/owner/steward/proposals/${p.id}`, {
                        decision: "rejected",
                      });
                      await loadProposals();
                    }}
                  >
                    Reject
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}

        {/* Chat transcript */}
        <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
          {messages.length === 0 && (
            <p className="muted">
              Ask your Steward to draft private notes, summarize incoming knocks, or propose public
              post / trust changes for 1-click approval.
            </p>
          )}
          {messages.map((m, i) => (
            <div key={i} className="card" style={{ marginBottom: 0, padding: 10 }}>
              <div className="muted" style={{ textTransform: "uppercase", fontSize: 10 }}>
                {m.role}
              </div>
              <pre className="pre-wrap" style={{ fontSize: 13 }}>{m.text}</pre>
            </div>
          ))}
        </div>
      </div>

      <div className="steward-footer">
        <textarea
          className="textarea"
          style={{ minHeight: 64 }}
          autoComplete="off"
          data-1p-ignore="true"
          data-lpignore="true"
          data-bwignore="true"
          placeholder="Ask your Steward..."
          value={prompt}
          onChange={(e) => setPrompt(e.target.value)}
        />
        <button
          className="btn btn-primary"
          disabled={busy || !prompt.trim()}
          onClick={() => void sendSteward()}
        >
          {busy ? "Thinking..." : "Send to Steward"}
        </button>
      </div>
    </aside>
  );
};
