import React, { useState } from "react";

export type PendingModal =
  | { kind: "identify"; handle: string }
  | { kind: "grant"; handle: string; rootKey: string; path: string; reason: string; expires?: string }
  | { kind: "knock"; handle: string; endpoint: string }
  | { kind: "claimInvite"; handle: string; endpoint: string; token: string }
  | { kind: "externalOrigins"; handle: string; origins: string[] };

interface ApprovalModalProps {
  modal: PendingModal | null;
  onCancel: () => void;
  onConfirmIdentify: () => void;
  onConfirmGrant: (path: string, expires?: string) => void;
  onConfirmKnock: (note: string) => void;
  onConfirmClaimInvite: (token: string) => void;
  onConfirmExternalOrigins: () => void;
}

/**
 * Native browser-controlled permission modal. Untrusted node UIs cannot spoof
 * identity disclosure, read grants, knocks, or CSP origin relaxations.
 */
export const ApprovalModal: React.FC<ApprovalModalProps> = ({
  modal,
  onCancel,
  onConfirmIdentify,
  onConfirmGrant,
  onConfirmKnock,
  onConfirmClaimInvite,
  onConfirmExternalOrigins,
}) => {
  const [note, setNote] = useState("");

  if (!modal) return null;

  return (
    <div className="modal-backdrop" role="dialog" aria-modal="true">
      <div className="modal-card">
        <div className="badge badge-green" style={{ marginBottom: 10 }}>
          myu Trusted Browser Confirmation
        </div>

        {modal.kind === "identify" && (
          <>
            <h3 style={{ margin: "0 0 8px" }}>Identify yourself to {modal.handle}?</h3>
            <p className="muted">
              Your Home Node will sign this visit with its Ed25519 key so{" "}
              <strong className="mono">{modal.handle}</strong> can reveal content matching your
              trust tier.
            </p>
            <div className="modal-actions">
              <button className="btn" onClick={onCancel}>Stay Anonymous</button>
              <button className="btn btn-primary" onClick={onConfirmIdentify}>Identify as Me</button>
            </div>
          </>
        )}

        {modal.kind === "grant" && (
          <>
            <h3 style={{ margin: "0 0 8px" }}>Grant scoped read access?</h3>
            <p className="muted">
              <strong className="mono">{modal.handle}</strong> is requesting revocable read access
              to a path on your Home Node. Approving will also identify you to this node so it can
              fetch the permitted path:
            </p>
            <div className="diff-box">
              {`PEER:    ${modal.handle}\nROOTKEY: ${modal.rootKey.slice(0, 28)}...\nPATH:    ${modal.path}\nREASON:  ${modal.reason || "(none provided)"}\nEXPIRES: ${modal.expires || "until revoked"}`}
            </div>
            <div className="modal-actions">
              <button className="btn" onClick={onCancel}>Deny</button>
              <button
                className="btn btn-primary"
                onClick={() => onConfirmGrant(modal.path, modal.expires)}
              >
                Grant Read Access
              </button>
            </div>
          </>
        )}

        {modal.kind === "knock" && (
          <>
            <h3 style={{ margin: "0 0 8px" }}>Knock on {modal.handle}</h3>
            <p className="muted">
              Send a signed intro note. If mutual friends vouch for you in their{" "}
              <code>links.json</code>, your knock will carry their vouch badges automatically.
            </p>
            <textarea
              className="textarea"
              autoComplete="off"
              data-1p-ignore="true"
              data-lpignore="true"
              data-bwignore="true"
              placeholder="Hi! We met at the Austin meetup..."
              value={note}
              onChange={(e) => setNote(e.target.value)}
            />
            <div className="modal-actions">
              <button className="btn" onClick={onCancel}>Cancel</button>
              <button
                className="btn btn-primary"
                onClick={() => {
                  onConfirmKnock(note || "Hello from myu!");
                  setNote("");
                }}
              >
                Send Signed Knock
              </button>
            </div>
          </>
        )}

        {modal.kind === "claimInvite" && (
          <>
            <h3 style={{ margin: "0 0 8px" }}>Claim one-time invite from {modal.handle}?</h3>
            <p className="muted">
              Your Home Node will send a signed <code>claim_invite</code> request to{" "}
              <strong className="mono">{modal.handle}</strong> using this single-use token so they
              can add you to their preset trust tier/circle:
            </p>
            <div className="diff-box">
              {`TARGET: ${modal.handle}\nTOKEN:  ${modal.token.slice(0, 14)}...`}
            </div>
            <div className="modal-actions">
              <button className="btn" onClick={onCancel}>Ignore Invite</button>
              <button
                className="btn btn-primary"
                onClick={() => onConfirmClaimInvite(modal.token)}
              >
                Claim Invite &amp; Identify
              </button>
            </div>
          </>
        )}

        {modal.kind === "externalOrigins" && (
          <>
            <h3 style={{ margin: "0 0 8px" }}>Allow external origins for {modal.handle}?</h3>
            <p className="muted">
              By default, sandboxed views block all third-party network loads (<code>connect-src 'none'</code>).
              Opting in allows this node's sandboxed iframe to load styles/media/scripts from:
            </p>
            <div className="diff-box">{modal.origins.join("\n")}</div>
            <div className="modal-actions">
              <button className="btn" onClick={onCancel}>Keep Strict CSP</button>
              <button className="btn btn-primary" onClick={onConfirmExternalOrigins}>
                Allow for This Session
              </button>
            </div>
          </>
        )}
      </div>
    </div>
  );
};
