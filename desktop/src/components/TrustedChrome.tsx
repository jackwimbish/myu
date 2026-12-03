import React from "react";
import type { Manifest, ScopedGrant } from "../protocol/types";

interface TrustedChromeProps {
  manifest: Manifest | null;
  identified: boolean;
  activeGrants: ScopedGrant[];
  declaredExternalOrigins: string[];
  externalOriginsAllowed: boolean;
  onToggleIdentify: () => void;
  onOpenKnock: () => void;
  onAllowExternalOrigins: () => void;
}

/**
 * Trusted Top Bar rendered strictly outside any untrusted node canvas.
 * Displays verified handle, Human vs AI Service kind, Anonymous vs Identified state,
 * active grants shared with this node, and opt-in external origin controls.
 */
export const TrustedChrome: React.FC<TrustedChromeProps> = ({
  manifest,
  identified,
  activeGrants,
  declaredExternalOrigins,
  externalOriginsAllowed,
  onToggleIdentify,
  onOpenKnock,
  onAllowExternalOrigins,
}) => {
  if (!manifest) {
    return (
      <div className="trusted-chrome">
        <div className="trusted-chrome-left">
          <span className="badge badge-muted">No external node loaded</span>
          <span className="muted">Browsing is anonymous by default until you identify.</span>
        </div>
      </div>
    );
  }

  const nodeGrants = activeGrants.filter((g) => g.rootKey === manifest.rootKey);

  return (
    <div className="trusted-chrome" role="region" aria-label="Trusted node identity bar">
      <div className="trusted-chrome-left">
        <span className="mono" style={{ fontWeight: 700 }}>
          myu://{manifest.handle}
        </span>
        <span className={`badge ${manifest.kind === "agent" ? "badge-blue" : "badge-green"}`}>
          {manifest.kind === "agent" ? "AI Service" : "Human Node"}
        </span>
        <span className={`badge ${identified ? "badge-green" : "badge-muted"}`}>
          {identified ? "Identified (Signed)" : "Anonymous"}
        </span>
        {nodeGrants.length > 0 && (
          <span className="badge badge-amber">
            {nodeGrants.length} active grant{nodeGrants.length === 1 ? "" : "s"}
          </span>
        )}
        {declaredExternalOrigins.length > 0 && (
          <button
            className={`btn btn-sm ${externalOriginsAllowed ? "btn-primary" : ""}`}
            onClick={onAllowExternalOrigins}
            title={declaredExternalOrigins.join(", ")}
          >
            {externalOriginsAllowed
              ? `External Origins Allowed (${declaredExternalOrigins.length})`
              : `Blocked External Origins (${declaredExternalOrigins.length}) — Opt In`}
          </button>
        )}
      </div>

      <div className="trusted-chrome-right">
        <button className="btn btn-sm" onClick={onOpenKnock}>
          Knock / Connect
        </button>
        <button
          className={`btn btn-sm ${identified ? "" : "btn-primary"}`}
          onClick={onToggleIdentify}
        >
          {identified ? "Browse Anonymously" : "Identify as Me"}
        </button>
      </div>
    </div>
  );
};
