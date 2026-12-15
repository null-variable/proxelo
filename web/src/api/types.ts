// Shapes of the control plane API (internal/api, internal/store).
import type { FieldError } from "./client";

export type Role = "guest" | "viewer" | "editor" | "operator" | "admin" | "owner";

export const ROLE_RANK: Record<Role, number> = { guest: 0, viewer: 1, editor: 2, operator: 3, admin: 4, owner: 5 };
export const ROLES = Object.keys(ROLE_RANK) as Role[];
// Roles a group grants its members.
export const GROUP_ROLES: Role[] = ["viewer", "editor", "operator", "admin"];

export interface User {
  id: string;
  name: string;
  role: Role;
  totpEnabled: boolean;
  // "issuer|subject" of a single sign-on account.
  sso?: string;
  createdAt: string;
}

export interface OIDCSettings {
  enabled: boolean;
  issuer: string;
  clientId: string;
  clientSecret?: string;
  redirectUrl: string;
  label?: string;
  scopes?: string[];
  nameClaim?: string;
  groupsClaim?: string;
  mappings?: { group: string; role: Role }[];
  defaultRole?: Role | "";
  domains?: string[];
}

export interface Me {
  user: User;
  role: Role;
  via: "session" | "token";
  csrfToken?: string;
  // Effective role per group ID, inherited from parent groups.
  groupRoles: Record<string, Role>;
}

export interface Member {
  user: string;
  role: Role;
}

// What POST /groups/{id}/adopt moved, and what stayed because something
// outside the move uses it.
export interface AdoptPlan {
  moved: { kind: Kind; id: string; name: string }[];
  shared: { kind: Kind; id: string; name: string; usedBy?: string[] }[];
}

export interface Group {
  id: string;
  name: string;
  parent?: string;
  description?: string;
  domains: string[];
  members: Member[];
  createdAt: string;
}

export interface TrafficCount {
  requests: number;
  errors: number;
}

export interface GraphNode {
  id: string;
  kind: Kind | "targets";
  name: string;
  group?: string;
  detail?: string;
  disabled?: boolean;
  down?: boolean;
  health?: string;
  traffic?: TrafficCount;
}

export interface GraphEdge {
  from: string;
  to: string;
  field: string;
  traffic?: TrafficCount;
}

export interface Graph {
  nodes: GraphNode[];
  edges: GraphEdge[];
}

export interface Token {
  id: string;
  user: string;
  name: string;
  role: Role;
  cidrs?: string[];
  expiresAt: string;
  createdAt: string;
  lastUsed?: string;
}

export interface AuditEntry {
  seq: number;
  at: string;
  actor: string;
  action: string;
  target: string;
}

// A resource as the API returns it; spec depends on the kind.
export interface Resource {
  id: string;
  name: string;
  description?: string;
  labels?: Record<string, string>;
  group?: string;
  // Groups that read the resource and reference it; only group edits it.
  sharedWith?: string[];
  enabled?: boolean;
  resourceVersion: number;
  createdAt: string;
  updatedAt: string;
  spec: any;
}

export type Kind = "sites" | "routes" | "listeners" | "upstreams" | "certificates" | "policies" | "lookups" | "streams";

export const KINDS: Record<Kind, { label: string; one: string }> = {
  sites: { label: "Sites", one: "site" },
  routes: { label: "Routes", one: "route" },
  listeners: { label: "Listeners", one: "listener" },
  upstreams: { label: "Upstreams", one: "upstream" },
  certificates: { label: "Certificates", one: "certificate" },
  policies: { label: "Policies", one: "policy" },
  lookups: { label: "Lookup tables", one: "lookup table" },
  streams: { label: "Streams", one: "stream" },
};

export function isKind(s: string): s is Kind {
  return s in KINDS;
}

// Starter bodies for new resources.
export const TEMPLATES: Record<Kind, Partial<Resource>> = {
  listeners: { name: "http", spec: { address: "0.0.0.0:80" } },
  sites: { name: "example", spec: { listeners: [], hostnames: [{ type: "exact", value: "example.com" }], routes: [] } },
  routes: {
    name: "root",
    spec: { match: { path: { type: "prefix", value: "/" } }, action: { type: "return", return: { status: 200, text: "ok" } } },
  },
  upstreams: { name: "backend", spec: { targets: [{ address: "192.0.2.10:8080" }], keepalive: {} } },
  certificates: { name: "example-com", spec: { source: "acme", domains: ["example.com"] } },
  policies: {
    name: "security-headers",
    spec: { type: "headers", headers: { response: { set: { "Strict-Transport-Security": "max-age=31536000" } } } },
  },
  lookups: {
    name: "mobile",
    spec: { type: "map", source: "$http_user_agent", map: { entries: [{ match: "regexCI", key: "mobile|android|iphone", value: "1" }], default: "0" } },
  },
  streams: { name: "postgres", spec: { address: "0.0.0.0:5432", routes: [{ upstream: "" }] } },
};

export type ItemOp = "create" | "update" | "delete";

export interface ChangeSet {
  id: string;
  author: string;
  message: string;
  baseRevision: number;
  createdAt: string;
  updatedAt: string;
  items: { kind: string; id: string; op: ItemOp }[];
}

export interface Change {
  path: string;
  old?: unknown;
  new?: unknown;
}

export interface ResourceDiff {
  kind: Kind;
  id: string;
  name: string;
  op: ItemOp;
  drifted?: boolean;
  changes?: Change[];
}

export interface EffectiveDiff {
  kind: string;
  id: string;
  op: "added" | "removed" | "changed";
  changes?: Change[];
}

export interface DiffResult {
  resources: ResourceDiff[];
  effective?: EffectiveDiff[];
  errors?: FieldError[];
}

export interface Finding {
  path: string;
  message: string;
  level: "warning" | "safety";
}

export interface Validation {
  valid: boolean;
  errors?: FieldError[];
  warnings?: Finding[];
}

export type RevisionStatus = "pending" | "confirmed" | "reverted";

export interface Revision {
  revision: number;
  createdAt: string;
  author: string;
  message: string;
  hash: string;
  status: RevisionStatus;
  confirmBy?: string;
  tag?: string;
  guard?: string;
}

export interface NodeStatus {
  nodeId: string;
  proxyVersion: string;
  remote: boolean;
  connectedAt: string;
  activeRevision: number;
  sentRevision: number;
  failedRevision?: number;
  error?: string;
  unhealthy?: UnhealthyTarget[];
}

export interface BackupInfo {
  name: string;
  kind: "manual" | "scheduled" | "auto";
  size: number;
  createdAt: string;
}

export interface BackupSchedule {
  enabled: boolean;
  everyHours: number;
  keep: number;
}

export interface NodeToken {
  id: string;
  name: string;
  createdAt: string;
  lastUsed?: string;
}

export interface NodePort {
  listen: string;
  fingerprint: string;
}

export interface UnhealthyTarget {
  upstreamId: string;
  address: string;
  error?: string;
}

export interface Traffic {
  requests: number;
  serverErrors: number;
  upstreamAttempts: number;
  upstreamFailures: number;
}

export interface Header {
  name: string;
  value: string;
}

export interface SimResult {
  kind?: string;
  status?: number;
  site?: string;
  route?: string;
  uri?: string;
  location?: string;
  body?: string;
  file?: string;
  upstream?: string;
  targets?: string[];
  trace?: string[];
  responseHeaders?: Header[];
  requestHeaders?: Header[];
}

export interface SimRun {
  revision?: number;
  changeset?: string;
  error?: string;
  results: SimResult[];
}

export interface Items<T> {
  items: T[];
}
