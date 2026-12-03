import type { ACLRule, FolderDefault, ScopedGrant, Tier, Visitor } from "./types";

const TIER_RANK: Record<Tier, number> = {
  public: 0,
  known: 1,
  friend: 2,
  close: 3,
  owner: 4,
};

export function normalizePath(raw: string): string {
  let s = raw.trim();
  if (!s) throw new Error("empty path");
  if (s.includes("\\") || s.includes("\0")) throw new Error("invalid characters in path");
  if (!s.startsWith("/")) s = "/" + s;
  const parts = s.split("/");
  const out: string[] = [];
  for (const seg of parts) {
    if (seg === "..") throw new Error("path traversal not allowed");
    if (!seg || seg === ".") continue;
    out.push(seg);
  }
  if (out.length === 0) throw new Error("path cannot be root");
  return "/" + out.join("/");
}

export function evaluateACL(
  docPath: string,
  explicitRule: ACLRule | undefined,
  folderDefaults: FolderDefault[],
  grants: ScopedGrant[],
  visitor: Visitor,
  now: Date
): boolean {
  let cleaned: string;
  try {
    cleaned = normalizePath(docPath);
  } catch {
    return false;
  }

  if (visitor.isOwner) return true;

  if (visitor.rootKey) {
    for (const g of grants) {
      if (g.rootKey !== visitor.rootKey) continue;
      if (g.expiresAt) {
        const exp = Date.parse(g.expiresAt);
        if (Number.isNaN(exp) || now.getTime() > exp) continue;
      }
      if (grantMatchesPath(g.path, cleaned)) return true;
    }
  }

  const effective = resolveEffectiveACL(cleaned, explicitRule, folderDefaults);

  if (visitor.rootKey && effective.allowRootKeys?.includes(visitor.rootKey)) {
    return true;
  }

  const vRank = TIER_RANK[visitor.tier];
  const mRank = TIER_RANK[effective.minTier];
  if (vRank !== undefined && mRank !== undefined && effective.minTier !== "owner" && vRank >= mRank) {
    return true;
  }

  if (effective.circles?.length && visitor.circles?.length) {
    const vSet = new Set(visitor.circles.map((c) => c.trim().toLowerCase()));
    for (const c of effective.circles) {
      if (vSet.has(c.trim().toLowerCase())) return true;
    }
  }

  return false;
}

function resolveEffectiveACL(
  cleanedPath: string,
  explicit: ACLRule | undefined,
  defaults: FolderDefault[]
): ACLRule {
  if (explicit) {
    return { ...explicit, minTier: explicit.minTier || "owner" };
  }
  let bestLen = -1;
  let best: FolderDefault | undefined;
  for (const fd of defaults) {
    let pref = fd.prefix.startsWith("/") ? fd.prefix : "/" + fd.prefix;
    if (!pref.endsWith("/")) pref += "/";
    if (cleanedPath.startsWith(pref) && pref.length > bestLen) {
      bestLen = pref.length;
      best = fd;
    }
  }
  return { minTier: best ? best.minTier : "owner" };
}

function grantMatchesPath(grantPath: string, targetPath: string): boolean {
  let gp = grantPath.trim();
  if (!gp) return false;
  if (!gp.startsWith("/")) gp = "/" + gp;
  return gp.endsWith("/") ? targetPath.startsWith(gp) : targetPath === gp;
}
