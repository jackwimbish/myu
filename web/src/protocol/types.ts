export type Tier = "public" | "known" | "friend" | "close" | "owner";

export type DeviceScope = "owner:admin" | "owner:read" | "peer:visit" | "steward:draft";

export interface DeviceKey {
  keyId: string;
  publicKey: string;
  createdAt: string;
  expiresAt?: string;
  scopes?: DeviceScope[];
  rootSig?: string;
}

export interface Capability {
  name: string;
  description: string;
  inputSchema?: Record<string, unknown>;
}

export interface Manifest {
  myuVersion: string;
  handle: string;
  kind: "human" | "agent" | string;
  displayName: string;
  rootKey: string;
  handleSig: string;
  endpoint: string;
  deviceKeys: DeviceKey[];
  capabilities?: Capability[];
}

export interface ACLRule {
  path?: string;
  minTier: Tier;
  circles?: string[];
  allowRootKeys?: string[];
}

export interface FolderDefault {
  prefix: string;
  minTier: Tier;
}

export interface ScopedGrant {
  id?: string;
  rootKey: string;
  handle?: string;
  path: string;
  expiresAt?: string;
  createdAt?: string;
}

export interface Visitor {
  handle?: string;
  rootKey?: string;
  tier: Tier;
  circles?: string[];
  isOwner?: boolean;
  anonymous?: boolean;
}

export interface Doc {
  path: string;
  rev: number;
  contentType: string;
  metadata?: Record<string, unknown>;
  body?: string;
  acl?: ACLRule;
  updatedAt: string;
}

export interface LinkEntry {
  handle: string;
  kind: "human" | "agent" | string;
  note?: string;
  tags?: string[];
  minTier?: Tier;
  circles?: string[];
}

export interface Theme {
  accent?: string;
  surface?: string;
  font?: string;
}

export interface Block {
  type:
    | "Hero"
    | "Markdown"
    | "Feed"
    | "Grid"
    | "Card"
    | "Chat"
    | "ActionForm"
    | "NodeLinks"
    | "Button"
    | "Widget"
    | string;
  heading?: string;
  subtitle?: string;
  body?: string;
  source?: string;
  limit?: number;
  height?: number;
  html?: string;
  action?: string;
  label?: string;
  target?: string;
  minTier?: Tier;
  circles?: string[];
  items?: Doc[];
  links?: LinkEntry[];
  externalOrigins?: string[];
  props?: Record<string, unknown>;
}

export interface ViewResponse {
  mode: "blocks" | "sandbox";
  title: string;
  theme?: Theme;
  blocks?: Block[];
  html?: string;
  externalOrigins?: string[];
}

export interface PeerRecord {
  rootKey: string;
  handle: string;
  endpoint?: string;
  displayName?: string;
  kind?: string;
  tier: Tier;
  circles?: string[];
  vouchedHandles?: string[];
  updatedAt?: string;
}

export interface KnockRecord {
  id: string;
  rootKey: string;
  handle: string;
  endpoint?: string;
  note: string;
  vouchedBy?: string[];
  status: "pending" | "approved" | "ignored";
  createdAt: string;
}

export interface UpdateEvent {
  id: number;
  peerHandle: string;
  peerRootKey: string;
  docPath?: string;
  reason: string;
  summary: string;
  createdAt: string;
}

export interface StewardProposal {
  id: string;
  action: string;
  summary: string;
  args: Record<string, unknown>;
  diff: string;
  status: "pending" | "approved" | "rejected";
  createdAt: string;
}

export interface AuthSessionInfo {
  authenticated: boolean;
  handle: string;
  displayName: string;
  kind?: string;
  rootKey?: string;
  sessionId?: string;
  sessionLabel?: string;
  passkeyCount?: number;
}

export interface PasskeyRecord {
  id: string;
  credentialId: string;
  alg: number;
  signCount: number;
  label: string;
  createdAt: string;
  lastUsedAt?: string;
}

export interface BrowserSession {
  id: string;
  label: string;
  createdAt: string;
  lastSeenAt: string;
  expiresAt: string;
}

export interface PinnedNode {
  label: string;
  handle: string;
}

export interface VisitResult {
  manifest: Manifest;
  view: ViewResponse;
  identified: boolean;
}

export interface InteractResult {
  status: number;
  contentType: string;
  body: string;
  sseChunks: string[];
}
