import { invoke } from "@tauri-apps/api/core";
import type {
  DeviceIdentity,
  HomeNodeSession,
  InteractResult,
  VisitResult,
} from "../protocol/types";

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

export async function getDeviceIdentity(): Promise<DeviceIdentity> {
  if (!isTauriRuntime()) {
    return {
      keyId: "browser-preview",
      publicKey: "ed25519:preview-mode-only",
      storageBackend: "web-preview",
    };
  }
  return invoke<DeviceIdentity>("get_device_identity");
}

export async function reloadHomeNodeConfig(): Promise<HomeNodeSession> {
  if (!isTauriRuntime()) {
    return getHomeNodeConfig();
  }
  return invoke<HomeNodeSession>("reload_home_node_config");
}

export async function getHomeNodeConfig(): Promise<HomeNodeSession> {
  if (!isTauriRuntime()) {
    return {
      handle: "",
      baseUrl: "",
      ownerToken: "",
      allowLocalHttp: true,
      configPath: "~/.myu/desktop.json",
      configLoaded: false,
      pinnedNodes: [
        { label: "Local Home Node", handle: "localhost:8080" },
        { label: "Book Curator AI", handle: "localhost:8090" },
      ],
    };
  }
  return invoke<HomeNodeSession>("get_home_node_config");
}

export async function enrollDeviceWithHomeNode(
  scopes?: string[]
): Promise<Record<string, unknown>> {
  if (!isTauriRuntime()) {
    throw new Error("OS Keychain device enrollment requires the Tauri desktop app.");
  }
  return invoke<Record<string, unknown>>("enroll_device_with_home_node", {
    scopes: scopes ?? null,
  });
}

export async function visitNode(
  rawHandle: string,
  viewPath?: string,
  identify = false
): Promise<VisitResult> {
  if (!isTauriRuntime()) {
    const base = rawHandle.startsWith("http") ? rawHandle : `http://${rawHandle}`;
    const mRes = await fetch(`${base}/.well-known/myu.json`);
    if (!mRes.ok) throw new Error(`manifest returned ${mRes.status}`);
    const manifest = await mRes.json();
    const cleanSub = (viewPath ?? "").replace(/^\/+/, "");
    const viewUrl = cleanSub ? `${manifest.endpoint}/view/${cleanSub}` : `${manifest.endpoint}/view`;
    const vRes = await fetch(viewUrl);
    if (!vRes.ok) throw new Error(`GET /view returned ${vRes.status}`);
    const view = await vRes.json();
    return { manifest, view, identified: false };
  }
  return invoke<VisitResult>("visit_node", {
    rawHandle,
    viewPath: viewPath ?? null,
    identify,
  });
}

export async function interactNode(
  endpoint: string,
  payload: Record<string, unknown>,
  identify: boolean,
  streamSse = false
): Promise<InteractResult> {
  if (!isTauriRuntime()) {
    const res = await fetch(`${endpoint.replace(/\/+$/, "")}/interact`, {
      method: "POST",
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
  return invoke<InteractResult>("interact_node", {
    endpoint,
    payload,
    identify,
    streamSse,
  });
}

export async function fetchAuthenticatedAsset(
  endpoint: string,
  assetId: string,
  identify: boolean
): Promise<string> {
  if (!isTauriRuntime()) {
    return `${endpoint.replace(/\/+$/, "")}/assets/${assetId}`;
  }
  return invoke<string>("fetch_authenticated_asset", {
    endpoint,
    assetId,
    identify,
  });
}

export async function registerSandboxView(
  viewId: string,
  html: string,
  nodeEndpoint: string,
  identified: boolean,
  allowedExternalOrigins: string[]
): Promise<string | null> {
  if (!isTauriRuntime()) {
    return null; // Caller falls back to srcDoc in web preview
  }
  return invoke<string>("register_sandbox_view", {
    viewId,
    html,
    nodeEndpoint,
    identified,
    allowedExternalOrigins,
  });
}

export async function ownerRequest<T = Record<string, unknown>>(
  method: string,
  path: string,
  body?: unknown
): Promise<T> {
  if (!isTauriRuntime()) {
    const session = await getHomeNodeConfig();
    if (!session.baseUrl || !session.ownerToken) {
      throw new Error("Configure your Home Node URL and Owner Token first.");
    }
    const url = `${session.baseUrl.replace(/\/+$/, "")}/${path.replace(/^\/+/, "")}`;
    const res = await fetch(url, {
      method,
      headers: {
        Authorization: `Bearer ${session.ownerToken}`,
        ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    if (!res.ok) throw new Error(`Owner API ${path} (${res.status}): ${text}`);
    return (text ? JSON.parse(text) : { ok: true }) as T;
  }
  return invoke<T>("owner_request", {
    method,
    path,
    body: body ?? null,
  });
}
