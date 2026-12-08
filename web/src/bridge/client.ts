import { parseHandle } from "../protocol/handles";
import type {
  AuthSessionInfo,
  InteractResult,
  Manifest,
  ViewResponse,
  VisitResult,
} from "../protocol/types";

function allowLocalHTTP(): boolean {
  if (typeof window === "undefined") return false;
  const h = window.location.hostname;
  return h === "localhost" || h === "127.0.0.1" || h === "::1";
}

export async function getAuthSession(): Promise<AuthSessionInfo> {
  const res = await fetch("/owner/auth/session", { credentials: "same-origin" });
  if (!res.ok) {
    throw new Error(`Failed to check Home Node session (${res.status})`);
  }
  return (await res.json()) as AuthSessionInfo;
}

export async function loginWithOwnerToken(
  ownerToken: string,
  label?: string
): Promise<AuthSessionInfo> {
  const res = await fetch("/owner/auth/login", {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ownerToken, label: label ?? "" }),
  });
  const text = await res.text();
  if (!res.ok) {
    throw new Error(extractError(text, `Login failed (${res.status})`));
  }
  const data = JSON.parse(text) as {
    authenticated: boolean;
    handle: string;
    displayName: string;
    session?: { id: string; label: string };
  };
  return {
    authenticated: data.authenticated,
    handle: data.handle,
    displayName: data.displayName,
    sessionId: data.session?.id,
    sessionLabel: data.session?.label,
  };
}

export async function logoutSession(): Promise<void> {
  await fetch("/owner/auth/logout", {
    method: "POST",
    credentials: "same-origin",
  });
}

/**
 * Visits any myu node:
 * - Anonymous visits fetch directly from the browser via Peer Protocol CORS (zero Home Node visibility).
 * - Identified visits route through the Home Node's /owner/proxy/visit endpoint, signed server-side by node-1.
 */
export async function visitNode(
  rawHandle: string,
  viewPath?: string,
  identify = false
): Promise<VisitResult> {
  if (identify) {
    const res = await fetch("/owner/proxy/visit", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ handle: rawHandle, viewPath: viewPath ?? "" }),
    });
    const text = await res.text();
    if (!res.ok) {
      throw new Error(extractError(text, `Identified visit failed (${res.status})`));
    }
    return JSON.parse(text) as VisitResult;
  }

  // Anonymous direct browser fetch via stateless Peer Protocol CORS.
  const parsed = parseHandle(rawHandle, allowLocalHTTP());
  const mRes = await fetch(parsed.manifestUrl, { mode: "cors" });
  if (!mRes.ok) {
    throw new Error(`Manifest ${parsed.manifestUrl} returned ${mRes.status}`);
  }
  const manifest = (await mRes.json()) as Manifest;

  const cleanSub = (viewPath ?? "").replace(/^\/+/, "");
  const viewUrl = cleanSub
    ? `${manifest.endpoint.replace(/\/+$/, "")}/view/${cleanSub}`
    : `${manifest.endpoint.replace(/\/+$/, "")}/view`;

  const vRes = await fetch(viewUrl, { mode: "cors" });
  if (!vRes.ok) {
    const body = await vRes.text();
    throw new Error(`GET /view failed (${vRes.status}): ${body}`);
  }
  const view = (await vRes.json()) as ViewResponse;
  return { manifest, view, identified: false };
}

/**
 * Sends a typed POST /myu/interact call:
 * - Anonymous calls go directly via Peer CORS.
 * - Identified calls go through /owner/proxy/interact so the Home Node signs with its Ed25519 key + POST nonce.
 */
export async function interactNode(
  endpoint: string,
  payload: Record<string, unknown>,
  identify: boolean,
  streamSse = false
): Promise<InteractResult> {
  if (identify) {
    const res = await fetch("/owner/proxy/interact", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ endpoint, payload, streamSse }),
    });
    const text = await res.text();
    if (!res.ok) {
      throw new Error(extractError(text, `Signed interact failed (${res.status})`));
    }
    return JSON.parse(text) as InteractResult;
  }

  const res = await fetch(`${endpoint.replace(/\/+$/, "")}/interact`, {
    method: "POST",
    mode: "cors",
    headers: {
      "Content-Type": "application/json",
      ...(streamSse ? { Accept: "text/event-stream" } : {}),
    },
    body: JSON.stringify(payload),
  });
  const body = await res.text();
  const contentType = res.headers.get("content-type") ?? "application/json";
  const sseChunks = contentType.includes("text/event-stream")
    ? body
        .split("\n")
        .filter((l) => l.startsWith("data: "))
        .map((l) => l.slice(6))
    : [];
  return { status: res.status, contentType, body, sseChunks };
}

/**
 * Returns an authenticated same-origin proxy URL for private peer assets (authorized by HttpOnly session cookie),
 * or a direct asset URL when browsing anonymously.
 */
export function buildAssetUrl(endpoint: string, assetId: string, identify: boolean): string {
  if (identify) {
    const params = new URLSearchParams({ endpoint, id: assetId });
    return `/owner/proxy/asset?${params.toString()}`;
  }
  return `${endpoint.replace(/\/+$/, "")}/assets/${encodeURIComponent(assetId)}`;
}

/**
 * Invokes a same-origin Home-Node Owner API endpoint authenticated by the HttpOnly session cookie.
 */
export async function ownerRequest<T = Record<string, unknown>>(
  method: string,
  path: string,
  body?: unknown
): Promise<T> {
  const cleanPath = "/" + path.replace(/^\/+/, "");
  const res = await fetch(cleanPath, {
    method,
    credentials: "same-origin",
    headers: body !== undefined ? { "Content-Type": "application/json" } : undefined,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  if (!res.ok) {
    throw new Error(extractError(text, `Owner API ${cleanPath} (${res.status})`));
  }
  return (text ? JSON.parse(text) : { ok: true }) as T;
}

function extractError(raw: string, fallback: string): string {
  try {
    const parsed = JSON.parse(raw) as { error?: string };
    if (parsed.error) return parsed.error;
  } catch {
    // ignore
  }
  return raw.trim() || fallback;
}
