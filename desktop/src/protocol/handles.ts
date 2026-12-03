export interface ParsedHandle {
  normalized: string;
  kind: "domain" | "hosted";
  user: string;
  host: string;
  scheme: "https" | "http";
  manifestUrl: string;
}

const USER_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const HOST_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

export function parseHandle(raw: string, allowLocalHTTP = false): ParsedHandle {
  const s = raw.trim();
  if (!s) throw new Error("empty handle");
  if (/[\s?#]/.test(s)) {
    throw new Error("handle contains invalid whitespace or URL delimiters");
  }

  let lower = s.toLowerCase();
  if (lower.startsWith("myu://")) lower = lower.slice("myu://".length);
  if (lower.endsWith("/")) lower = lower.slice(0, -1);
  if (!lower || lower.includes("/")) {
    throw new Error("handle must not contain path segments");
  }

  let kind: "domain" | "hosted" = "domain";
  let user = "";
  let hostPart = lower;

  if (lower.includes("@")) {
    const parts = lower.split("@");
    if (parts.length !== 2) throw new Error("handle must contain at most one '@'");
    user = parts[0];
    hostPart = parts[1];
    kind = "hosted";
    if (!USER_RE.test(user) || user.includes("..")) {
      throw new Error(`invalid username "${user}"`);
    }
  }

  if (!hostPart) throw new Error("empty host");

  const { hostname, port } = splitHostPortOptional(hostPart);
  const local = isLocalHost(hostname);
  if (local) {
    if (!allowLocalHTTP) {
      throw new Error(`local host "${hostname}" not allowed when local HTTP is disabled`);
    }
  } else if (!isValidDomain(hostname)) {
    throw new Error(`invalid domain "${hostname}"`);
  }

  const scheme: "https" | "http" = local && allowLocalHTTP ? "http" : "https";
  const bracketedHost = hostname.includes(":") ? `[${hostname}]` : hostname;
  const normalizedHost = port ? `${bracketedHost}:${port}` : bracketedHost;

  const normalized = kind === "hosted" ? `${user}@${normalizedHost}` : normalizedHost;
  const manifestUrl =
    kind === "hosted"
      ? `${scheme}://${normalizedHost}/.well-known/myu/${user}.json`
      : `${scheme}://${normalizedHost}/.well-known/myu.json`;

  return { normalized, kind, user, host: normalizedHost, scheme, manifestUrl };
}

function splitHostPortOptional(hostPart: string): { hostname: string; port: string } {
  if (hostPart.startsWith("[")) {
    if (hostPart.endsWith("]")) {
      return { hostname: hostPart.slice(1, -1), port: "" };
    }
    const idx = hostPart.lastIndexOf("]:");
    if (idx === -1) throw new Error(`invalid IPv6 host:port "${hostPart}"`);
    const hostname = hostPart.slice(1, idx);
    const port = hostPart.slice(idx + 2);
    validatePort(port);
    return { hostname, port };
  }
  const idx = hostPart.lastIndexOf(":");
  if (idx !== -1) {
    const hostname = hostPart.slice(0, idx);
    const port = hostPart.slice(idx + 1);
    validatePort(port);
    return { hostname, port };
  }
  return { hostname: hostPart, port: "" };
}

function validatePort(port: string): void {
  if (!/^\d+$/.test(port)) throw new Error(`invalid port "${port}"`);
  const n = Number(port);
  if (n < 1 || n > 65535) throw new Error(`invalid port "${port}"`);
}

function isLocalHost(hostname: string): boolean {
  return hostname === "localhost" || hostname === "127.0.0.1" || hostname === "::1";
}

function isValidDomain(hostname: string): boolean {
  if (!hostname || hostname.length > 253) return false;
  const labels = hostname.split(".");
  if (labels.length < 2) return false;
  return labels.every((lbl) => HOST_LABEL_RE.test(lbl));
}
