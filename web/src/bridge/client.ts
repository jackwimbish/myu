import { parseHandle } from "../protocol/handles";
import type {
  AuthSessionInfo,
  InteractResult,
  Manifest,
  PasskeyRecord,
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

export function isPasskeySupported(): boolean {
  return (
    typeof window !== "undefined" &&
    typeof window.PublicKeyCredential !== "undefined" &&
    typeof navigator !== "undefined" &&
    Boolean(navigator.credentials)
  );
}

function b64urlToBytes(input: string): Uint8Array<ArrayBuffer> {
  const pad = input.length % 4 === 0 ? "" : "=".repeat(4 - (input.length % 4));
  const b64 = (input + pad).replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64);
  const buf = new ArrayBuffer(bin.length);
  const out = new Uint8Array(buf);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToB64url(buf: ArrayBuffer | Uint8Array): string {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export async function registerPasskey(label?: string): Promise<PasskeyRecord> {
  if (!isPasskeySupported()) {
    throw new Error("Passkeys (WebAuthn) are not supported in this browser");
  }
  const beginRes = await fetch("/owner/auth/passkeys/register/begin", {
    method: "POST",
    credentials: "same-origin",
  });
  const beginText = await beginRes.text();
  if (!beginRes.ok) {
    throw new Error(extractError(beginText, `Passkey setup failed (${beginRes.status})`));
  }
  const opts = JSON.parse(beginText) as {
    challenge: string;
    rp: { id: string; name: string };
    user: { id: string; name: string; displayName: string };
    pubKeyCredParams: PublicKeyCredentialParameters[];
    authenticatorSelection?: AuthenticatorSelectionCriteria;
    attestation?: AttestationConveyancePreference;
    timeout?: number;
    excludeCredentials?: Array<{ type: "public-key"; id: string }>;
  };

  const cred = (await navigator.credentials.create({
    publicKey: {
      challenge: b64urlToBytes(opts.challenge),
      rp: opts.rp,
      user: {
        id: b64urlToBytes(opts.user.id),
        name: opts.user.name,
        displayName: opts.user.displayName,
      },
      pubKeyCredParams: opts.pubKeyCredParams,
      authenticatorSelection: opts.authenticatorSelection,
      attestation: opts.attestation ?? "none",
      timeout: opts.timeout ?? 60000,
      excludeCredentials: (opts.excludeCredentials ?? []).map((c) => ({
        type: "public-key" as const,
        id: b64urlToBytes(c.id),
      })),
    },
  })) as PublicKeyCredential | null;

  if (!cred) {
    throw new Error("Passkey registration cancelled");
  }
  const attResp = cred.response as AuthenticatorAttestationResponse;
  const finishRes = await fetch("/owner/auth/passkeys/register/finish", {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      challenge: opts.challenge,
      label: label ?? "",
      clientDataJSON: bytesToB64url(attResp.clientDataJSON),
      attestationObject: bytesToB64url(attResp.attestationObject),
    }),
  });
  const finishText = await finishRes.text();
  if (!finishRes.ok) {
    throw new Error(extractError(finishText, `Passkey registration failed (${finishRes.status})`));
  }
  const data = JSON.parse(finishText) as { passkey: PasskeyRecord };
  return data.passkey;
}

export async function loginWithPasskey(): Promise<AuthSessionInfo> {
  if (!isPasskeySupported()) {
    throw new Error("Passkeys (WebAuthn) are not supported in this browser");
  }
  const beginRes = await fetch("/owner/auth/passkeys/login/begin", {
    method: "POST",
    credentials: "same-origin",
  });
  const beginText = await beginRes.text();
  if (!beginRes.ok) {
    throw new Error(extractError(beginText, `Passkey sign-in failed (${beginRes.status})`));
  }
  const opts = JSON.parse(beginText) as {
    challenge: string;
    rpId: string;
    timeout?: number;
    userVerification?: UserVerificationRequirement;
    allowCredentials?: Array<{ type: "public-key"; id: string }>;
  };

  const cred = (await navigator.credentials.get({
    publicKey: {
      challenge: b64urlToBytes(opts.challenge),
      rpId: opts.rpId,
      timeout: opts.timeout ?? 60000,
      userVerification: opts.userVerification ?? "preferred",
      allowCredentials: (opts.allowCredentials ?? []).map((c) => ({
        type: "public-key" as const,
        id: b64urlToBytes(c.id),
      })),
    },
  })) as PublicKeyCredential | null;

  if (!cred) {
    throw new Error("Passkey sign-in cancelled");
  }
  const assertResp = cred.response as AuthenticatorAssertionResponse;
  const finishRes = await fetch("/owner/auth/passkeys/login/finish", {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      challenge: opts.challenge,
      credentialId: bytesToB64url(cred.rawId),
      clientDataJSON: bytesToB64url(assertResp.clientDataJSON),
      authenticatorData: bytesToB64url(assertResp.authenticatorData),
      signature: bytesToB64url(assertResp.signature),
    }),
  });
  const finishText = await finishRes.text();
  if (!finishRes.ok) {
    throw new Error(extractError(finishText, `Passkey verification failed (${finishRes.status})`));
  }
  const data = JSON.parse(finishText) as {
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

/**
 * Visits any myu node:
 * - Logged-out anonymous visits fetch directly from the browser via Peer Protocol CORS.
 * - Logged-in visits route through the Home Node's /owner/proxy/visit endpoint:
 *   - identify=true: signed server-side by node-1.
 *   - identify=false & useProxy=true: anonymous: true (zero X-Myu-* headers; hides residential IP & avoids CORS issues).
 */
export async function visitNode(
  rawHandle: string,
  viewPath?: string,
  identify = false,
  useProxy = false
): Promise<VisitResult> {
  if (identify || useProxy) {
    const res = await fetch("/owner/proxy/visit", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        handle: rawHandle,
        viewPath: viewPath ?? "",
        anonymous: !identify,
      }),
    });
    const text = await res.text();
    if (!res.ok) {
      throw new Error(
        extractError(text, `${identify ? "Identified" : "Proxied anonymous"} visit failed (${res.status})`)
      );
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
 * - Logged-out anonymous calls go directly via Peer CORS.
 * - Logged-in calls go through /owner/proxy/interact (signed if identify=true, or anonymous: true if useProxy=true).
 */
export async function interactNode(
  endpoint: string,
  payload: Record<string, unknown>,
  identify: boolean,
  streamSse = false,
  useProxy = false
): Promise<InteractResult> {
  if (identify || useProxy) {
    const res = await fetch("/owner/proxy/interact", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        endpoint,
        payload,
        streamSse,
        anonymous: !identify,
      }),
    });
    const text = await res.text();
    if (!res.ok) {
      throw new Error(extractError(text, `Interact failed (${res.status})`));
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

export interface OwnerLiveEvent {
  type: "knock" | "message" | "ping" | "proposal" | "peer_changed" | "doc_changed";
  summary: string;
  actor?: string;
  refId?: string;
  timestamp: string;
}

/**
 * Opens an authenticated SSE stream to GET /owner/events (authorized by the HttpOnly session cookie)
 * so knocks, DMs, peer pings, and Steward proposals appear live without manual refresh polling.
 */
export function subscribeOwnerEvents(
  onEvent: (ev: OwnerLiveEvent) => void,
  onStatus?: (connected: boolean) => void
): () => void {
  if (typeof EventSource === "undefined") {
    return () => {};
  }
  const es = new EventSource("/owner/events", { withCredentials: true });
  const eventTypes: Array<OwnerLiveEvent["type"]> = [
    "knock",
    "message",
    "ping",
    "proposal",
    "peer_changed",
    "doc_changed",
  ];

  es.addEventListener("ready", () => onStatus?.(true));
  es.onopen = () => onStatus?.(true);
  es.onerror = () => onStatus?.(false);

  for (const kind of eventTypes) {
    es.addEventListener(kind, (raw) => {
      try {
        const parsed = JSON.parse((raw as MessageEvent<string>).data) as OwnerLiveEvent;
        onEvent(parsed);
      } catch {
        // ignore malformed event frames
      }
    });
  }

  return () => {
    onStatus?.(false);
    es.close();
  };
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
