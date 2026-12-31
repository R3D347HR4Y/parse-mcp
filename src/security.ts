/**
 * Security layer for the HTTP transport and for tool access policy.
 *
 * Everything here is driven by environment variables so the same image can run
 * locally (stdio), on a laptop (HTTP, no auth) or exposed on a cluster (HTTP,
 * bearer tokens, read-only, blocked classes, redaction, rate limiting).
 */

import { createHash, timingSafeEqual } from "crypto";
import type { NextFunction, Request, Response } from "express";
import { Role, parseRole } from "./roles.js";

export type { Role } from "./roles.js";

// ============================================================================
// Env helpers
// ============================================================================

function envList(name: string): string[] {
  return (process.env[name] || "")
    .split(/[,\n]/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function envBool(name: string, fallback: boolean): boolean {
  const raw = process.env[name];
  if (raw === undefined || raw.trim() === "") return fallback;
  return ["1", "true", "yes", "on"].includes(raw.trim().toLowerCase());
}

function envInt(name: string, fallback: number): number {
  const raw = process.env[name];
  if (raw === undefined || raw.trim() === "") return fallback;
  const n = parseInt(raw, 10);
  return Number.isFinite(n) && n >= 0 ? n : fallback;
}

// ============================================================================
// Tool policy
// ============================================================================

/** Tools that change data, schema, permissions or config, or run server code. */
export const WRITE_TOOLS = new Set([
  "create_class",
  "delete_class",
  "purge_class",
  "add_field",
  "delete_field",
  "add_index",
  "delete_index",
  "update_class_permissions",
  "create_object",
  "update_object",
  "delete_object",
  "add_to_relation",
  "remove_from_relation",
  "run_cloud_function",
  "batch_create",
  "batch_update",
  "batch_delete",
  "update_config",
]);

/**
 * Tools reserved to rw callers: every write tool, plus aggregate_class, whose
 * expression language can reshape documents in ways no name filter can follow
 * (ro callers get group_class instead, see group.ts).
 */
export const RW_ONLY_TOOLS = new Set([...WRITE_TOOLS, "aggregate_class"]);

/**
 * Operators refused anywhere in the arguments, for every role:
 * - $out / $merge write collections (bypass disabled purge/delete/config tools)
 * - $function / $accumulator / $where run JavaScript inside MongoDB
 * - $getField / $setField / $unsetField / $objectToArray read or rename fields
 *   by computed name, which would defeat the internal-field rules below
 */
const FORBIDDEN_OPERATORS = new Set([
  "$out",
  "$merge",
  "$function",
  "$accumulator",
  "$where",
  "$getField",
  "$setField",
  "$unsetField",
  "$objectToArray",
  // One output document could hold a whole class, past the $limit cap.
  "$facet",
]);

/** Argument names whose values are plain field paths. */
const PATH_ARGS = new Set([
  "keys",
  "order",
  "include",
  "key",
  "field",
  "fieldName",
  "groupBy",
  "excludeKeys",
  "pointerField",
  "relationKey",
  "localField",
  "foreignField",
  "connectFromField",
  "connectToField",
]);

/**
 * Parse stores secrets in internal fields whose names start with "_"
 * (_hashed_password, _perishable_token, _email_verify_token, _session_token,
 * _auth_data_*...). Custom Parse fields must start with a letter, so "_" means
 * internal. Allowed: _id (aggregation), __type / __op (Parse JSON encoding),
 * _p_* pointers and _created_at / _updated_at (raw names needed in pipelines,
 * no secret in them).
 */
function isInternalSegment(seg: string): boolean {
  if (!seg.startsWith("_")) return false;
  return !(
    seg === "_id" ||
    seg === "__type" ||
    seg === "__op" ||
    seg === "_created_at" ||
    seg === "_updated_at" ||
    seg.startsWith("_p_")
  );
}

/**
 * Public names Parse maps onto secrets: sessionToken → _session_token,
 * authData.<provider>.* → _auth_data_<provider>, password → _hashed_password.
 * Only authData.<provider>.id is allowed (account linking lookups).
 */
function isSensitivePath(segments: string[]): boolean {
  const [first] = segments;
  if (first === "sessionToken" || first === "password") return true;
  if (first === "authData") return !(segments.length === 3 && segments[2] === "id");
  return segments.some(isInternalSegment);
}

/** "a.b.c" / "-a.b" / "a,b" → is any of these paths sensitive? */
function isSensitivePathList(value: string): boolean {
  return value
    .split(/[\s,]+/)
    .filter(Boolean)
    .some((p) => isSensitivePath(p.replace(/^-/, "").split(".")));
}

/**
 * Aggregation references: "$field.sub", "$$var.field", "$$ROOT"... Every
 * segment is checked, so "$u._perishable_token" after a $lookup is caught.
 */
function badReference(value: string): string | null {
  if (!value.startsWith("$")) return null;
  if (value.startsWith("$$")) {
    const [variable, ...rest] = value.slice(2).split(".");
    if (variable === "ROOT" || variable === "CURRENT") return "whole-document variables";
    return rest.length > 0 && isSensitivePath(rest) ? "internal field" : null;
  }
  return isSensitivePath(value.slice(1).split(".")) ? "internal field" : null;
}

/** Public-name secrets; "_"-prefixed internals are always redacted on top of these. */
const DEFAULT_REDACTED_FIELDS = [
  "sessionToken",
  "authData",
  "password",
  "_session_token",
  "_hashed_password",
  "_password_history",
  "_perishable_token",
  "_perishable_token_expires_at",
  "_email_verify_token",
  "_email_verify_token_expires_at",
];

function redactedFieldsFromEnv(): Set<string> {
  const raw = process.env.MCP_REDACTED_FIELDS;
  if (raw === undefined) return new Set(DEFAULT_REDACTED_FIELDS);
  if (raw.trim().toLowerCase() === "none") return new Set();
  return new Set(envList("MCP_REDACTED_FIELDS"));
}

export interface ToolPolicy {
  readOnly: boolean;
  /** Cap appended to every aggregation pipeline. */
  aggregateMaxResults: number;
  disabledTools: Set<string>;
  /** When non-empty, only these tools are exposed. */
  enabledTools: Set<string>;
  blockedClasses: Set<string>;
  redactedFields: Set<string>;
}

export function loadToolPolicy(): ToolPolicy {
  return {
    readOnly: envBool("MCP_READ_ONLY", false),
    aggregateMaxResults: envInt("MCP_AGGREGATE_MAX_RESULTS", 1000) || 1000,
    disabledTools: new Set(envList("MCP_DISABLED_TOOLS")),
    enabledTools: new Set(envList("MCP_ENABLED_TOOLS")),
    blockedClasses: new Set(envList("MCP_BLOCKED_CLASSES")),
    redactedFields: redactedFieldsFromEnv(),
  };
}

/** Policy of a caller: their role can only restrict the server-wide policy. */
export function policyForRole(policy: ToolPolicy, role: Role): ToolPolicy {
  return role === "ro" && !policy.readOnly ? { ...policy, readOnly: true } : policy;
}

export function isToolAllowed(policy: ToolPolicy, name: string): boolean {
  if (policy.enabledTools.size > 0 && !policy.enabledTools.has(name)) {
    return false;
  }
  if (policy.disabledTools.has(name)) return false;
  if (policy.readOnly && RW_ONLY_TOOLS.has(name)) return false;
  return true;
}

/** Visit every key and string value of a JSON-like value. */
function walk(
  value: unknown,
  visit: (key: string | null, v: unknown) => boolean,
  depth = 0
): boolean {
  if (depth > 64) return true; // refuse pathological nesting
  if (Array.isArray(value)) {
    return value.some((v) => visit(null, v) || walk(v, visit, depth + 1));
  }
  if (value && typeof value === "object") {
    return Object.entries(value as Record<string, unknown>).some(
      ([k, v]) => visit(k, v) || walk(v, visit, depth + 1)
    );
  }
  return false;
}

/**
 * Returns a reason string when the call must be refused, null otherwise.
 * Arguments are scanned deeply, so nothing can hide in `$inQuery`, `$select`,
 * `$lookup`, `include`, pointers, nested pipelines, etc.
 */
export function checkToolCall(
  policy: ToolPolicy,
  name: string,
  args: Record<string, unknown>
): string | null {
  if (!isToolAllowed(policy, name)) {
    return policy.readOnly && RW_ONLY_TOOLS.has(name)
      ? `Tool "${name}" is not allowed: your access is read-only.`
      : `Tool "${name}" is disabled on this server.`;
  }

  // Cloud function params are opaque to Parse queries: only the class block applies.
  const scanned = name === "run_cloud_function" ? { functionName: args.functionName } : args;

  let reason: string | null = null;
  const tooDeep = walk(args, (_k, v) => {
    if (typeof v === "string" && policy.blockedClasses.has(v)) {
      reason = `Access to class "${v}" is blocked on this server.`;
    }
    return reason !== null;
  });
  if (reason) return reason;
  if (tooDeep) return "Arguments are nested too deeply.";

  if (name === "aggregate_class" && !Array.isArray(args.pipeline)) {
    return "pipeline must be an array of stages.";
  }

  walk(scanned, (k, v) => {
    if (k !== null && FORBIDDEN_OPERATORS.has(k)) {
      reason = `Operator "${k}" is not allowed on this server.`;
    } else if (k !== null && !k.startsWith("$") && isSensitivePath(k.split("."))) {
      reason = `Field "${k.slice(0, 60)}" is not accessible (Parse internal or credential field).`;
    } else if (typeof v === "string" && badReference(v)) {
      reason = `Reference "${v.slice(0, 60)}" is not allowed (${badReference(v)}).`;
    } else if (k !== null && PATH_ARGS.has(k)) {
      const paths = typeof v === "string" ? [v] : Array.isArray(v) ? v.filter((x) => typeof x === "string") : [];
      const bad = paths.find((p) => isSensitivePathList(p));
      if (bad) reason = `Field "${String(bad).slice(0, 60)}" in "${k}" is not accessible.`;
    }
    return reason !== null;
  });
  return reason;
}

/** Arguments actually sent to Parse: aggregation pipelines get a result cap. */
export function sanitizeArgs(
  policy: ToolPolicy,
  name: string,
  args: Record<string, unknown>
): Record<string, unknown> {
  if (name === "aggregate_class" && Array.isArray(args.pipeline)) {
    return { ...args, pipeline: [...args.pipeline, { $limit: policy.aggregateMaxResults }] };
  }
  return args;
}

/** Deep copy of a tool result with redacted fields replaced. */
export function redact(policy: ToolPolicy, result: unknown): unknown {
  const fields = policy.redactedFields;
  // Parse internals are always hidden; MCP_REDACTED_FIELDS only changes the named list.
  const hidden = (k: string) => fields.has(k) || isInternalSegment(k);
  const plain = JSON.parse(JSON.stringify(result ?? null));
  const scrub = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(scrub);
    if (v && typeof v === "object") {
      const out: Record<string, unknown> = {};
      for (const [k, val] of Object.entries(v as Record<string, unknown>)) {
        out[k] = hidden(k) ? "[REDACTED]" : scrub(val);
      }
      return out;
    }
    return v;
  };
  return scrub(plain);
}

// ============================================================================
// HTTP security configuration
// ============================================================================

/** A team member (or a script): name, role and SHA-256 digest of their personal key. */
export interface TokenEntry {
  name: string;
  role: Role;
  digest: Buffer;
}

export interface HttpSecurityConfig {
  tokens: TokenEntry[];
  allowNoAuth: boolean;
  allowedHosts: Set<string>;
  allowedOrigins: Set<string>;
  trustProxy: boolean | number | string;
  rateLimitPerMinute: number;
  authFailureLimit: number;
  maxBodyBytes: string;
}

const MIN_TOKEN_LENGTH = 32;

function sha256(value: string): Buffer {
  return createHash("sha256").update(value, "utf8").digest();
}

/**
 * "name:role:value", "name:value" (role ro) or bare "value" (name token-N, role ro).
 * Roles: ro | rw.
 */
function parseTokenEntry(
  raw: string,
  index: number
): { name: string; role: Role | null; value: string } {
  const parts = raw.split(":").map((p) => p.trim());
  if (parts.length >= 3) {
    return { name: parts[0], role: parseRole(parts[1]), value: parts.slice(2).join(":") };
  }
  if (parts.length === 2) return { name: parts[0], role: "ro", value: parts[1] };
  return { name: `token-${index + 1}`, role: "ro", value: raw.trim() };
}

function parseTrustProxy(raw: string | undefined): boolean | number | string {
  if (raw === undefined || raw.trim() === "") return false;
  const v = raw.trim();
  if (/^\d+$/.test(v)) return parseInt(v, 10);
  if (v.toLowerCase() === "true") return true;
  if (v.toLowerCase() === "false") return false;
  return v; // CIDR list / "loopback, uniquelocal" etc.
}

/**
 * Loads and validates HTTP security settings. Throws on any misconfiguration
 * so the process refuses to start instead of running unprotected.
 */
export function loadHttpSecurityConfig(): HttpSecurityConfig {
  const tokens: TokenEntry[] = [];
  const errors: string[] = [];

  const add = (source: string, raw: string, i: number, toDigest: (v: string) => Buffer | null) => {
    const { name, role, value } = parseTokenEntry(raw, i);
    if (!role) {
      errors.push(`${source} entry "${name}" has an unknown role (use ro or rw)`);
      return;
    }
    const digest = toDigest(value);
    if (!digest) return;
    if (tokens.some((t) => t.name === name)) {
      errors.push(`${source}: token name "${name}" is used twice`);
      return;
    }
    tokens.push({ name, role, digest });
  };

  envList("MCP_AUTH_TOKENS").forEach((raw, i) =>
    add("MCP_AUTH_TOKENS", raw, i, (value) => {
      if (value.length < MIN_TOKEN_LENGTH) {
        errors.push(`MCP_AUTH_TOKENS entry #${i + 1} is shorter than ${MIN_TOKEN_LENGTH} characters`);
        return null;
      }
      return sha256(value);
    })
  );

  envList("MCP_AUTH_TOKEN_SHA256").forEach((raw, i) =>
    add("MCP_AUTH_TOKEN_SHA256", raw, i, (value) => {
      if (!/^[0-9a-fA-F]{64}$/.test(value)) {
        errors.push(`MCP_AUTH_TOKEN_SHA256 entry #${i + 1} is not a SHA-256 hex digest`);
        return null;
      }
      return Buffer.from(value, "hex");
    })
  );

  const allowNoAuth = envBool("MCP_ALLOW_NO_AUTH", false);
  if (tokens.length === 0 && !allowNoAuth) {
    errors.push(
      "No member key configured. Set MCP_AUTH_TOKEN_SHA256 or MCP_AUTH_TOKENS " +
        "(or MCP_ALLOW_NO_AUTH=true for local development only)."
    );
  }

  const masterKey = process.env.PARSE_MASTER_KEY || "";
  if (masterKey && tokens.some((t) => timingSafeEqual(t.digest, sha256(masterKey)))) {
    errors.push("An MCP auth token is equal to PARSE_MASTER_KEY. Use a distinct token.");
  }

  if (errors.length > 0) {
    throw new Error(`Invalid HTTP security configuration:\n  - ${errors.join("\n  - ")}`);
  }

  return {
    tokens,
    allowNoAuth,
    allowedHosts: new Set(envList("MCP_ALLOWED_HOSTS").map((h) => h.toLowerCase())),
    allowedOrigins: new Set(envList("MCP_ALLOWED_ORIGINS")),
    trustProxy: parseTrustProxy(process.env.MCP_TRUST_PROXY),
    rateLimitPerMinute: envInt("MCP_RATE_LIMIT_PER_MINUTE", 120),
    authFailureLimit: envInt("MCP_AUTH_FAILURE_LIMIT", 10),
    maxBodyBytes: process.env.MCP_MAX_BODY_SIZE || "1mb",
  };
}

/**
 * The member owning a key, or null. Compares against every entry in constant
 * time so timing does not reveal which one matched.
 */
export function findMemberByKey(cfg: HttpSecurityConfig, key: string): TokenEntry | null {
  const digest = sha256(key);
  let found: TokenEntry | null = null;
  for (const t of cfg.tokens) {
    if (timingSafeEqual(digest, t.digest) && !found) found = t;
  }
  return found;
}

export function findMember(cfg: HttpSecurityConfig, name: string): TokenEntry | null {
  return cfg.tokens.find((t) => t.name === name) ?? null;
}

/** Short, non-reversible id of a member's current key (changes when the key is rotated). */
export function keyFingerprint(entry: TokenEntry): string {
  return createHash("sha256").update(entry.digest).digest("base64url").slice(0, 16);
}

// ============================================================================
// Middlewares
// ============================================================================

/** Fixed-window counter, in memory, per key. Good enough per pod. */
class WindowCounter {
  private hits = new Map<string, { count: number; resetAt: number }>();

  constructor(private readonly windowMs: number) {
    setInterval(() => this.sweep(), windowMs).unref();
  }

  hit(key: string): number {
    const now = Date.now();
    const entry = this.hits.get(key);
    if (!entry || entry.resetAt <= now) {
      this.hits.set(key, { count: 1, resetAt: now + this.windowMs });
      return 1;
    }
    entry.count += 1;
    return entry.count;
  }

  retryAfterSeconds(key: string): number {
    const entry = this.hits.get(key);
    return entry ? Math.max(1, Math.ceil((entry.resetAt - Date.now()) / 1000)) : 1;
  }

  private sweep() {
    const now = Date.now();
    for (const [k, v] of this.hits) if (v.resetAt <= now) this.hits.delete(k);
  }
}

export function securityHeaders(_req: Request, res: Response, next: NextFunction) {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'");
  res.setHeader("Strict-Transport-Security", "max-age=63072000; includeSubDomains");
  next();
}

function jsonRpcError(res: Response, status: number, message: string) {
  res.status(status).json({ jsonrpc: "2.0", error: { code: -32001, message }, id: null });
}

/** Rejects requests whose Host is not allow-listed (DNS rebinding). */
export function hostGuard(cfg: HttpSecurityConfig) {
  return (req: Request, res: Response, next: NextFunction) => {
    if (cfg.allowedHosts.size > 0) {
      const host = (req.headers.host || "").toLowerCase().replace(/:\d+$/, "");
      if (!cfg.allowedHosts.has(host)) {
        return jsonRpcError(res, 403, "Forbidden host");
      }
    }
    next();
  };
}

/** Rejects browser requests from origins that are not allow-listed (CSRF). */
export function originGuard(cfg: HttpSecurityConfig) {
  return (req: Request, res: Response, next: NextFunction) => {
    const origin = req.headers.origin;
    if (origin && !cfg.allowedOrigins.has(origin)) {
      return jsonRpcError(res, 403, "Forbidden origin");
    }
    if (origin) {
      res.setHeader("Access-Control-Allow-Origin", origin);
      res.setHeader("Vary", "Origin");
      res.setHeader("Access-Control-Allow-Headers", "Authorization, Content-Type, Mcp-Session-Id, Mcp-Protocol-Version");
      res.setHeader("Access-Control-Expose-Headers", "Mcp-Session-Id, WWW-Authenticate");
      res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
      if (req.method === "OPTIONS") return res.status(204).end();
    }
    next();
  };
}

export interface AuthenticatedRequest extends Request {
  mcpClient?: string;
  mcpRole?: Role;
}

/** Verifies OAuth access tokens (see oauth.ts). */
export interface AccessTokenVerifier {
  verifyAccessToken(token: string): Promise<{ extra?: Record<string, unknown> }>;
  readonly resourceMetadataUrl: string;
}

/**
 * Bearer authentication: static team tokens (SHA-256 digests compared with
 * timingSafeEqual) and, when enabled, OAuth access tokens. Sets the caller's
 * name and role on the request. Failed attempts are throttled per IP.
 */
export function bearerAuth(cfg: HttpSecurityConfig, oauth?: AccessTokenVerifier) {
  const failures = new WindowCounter(15 * 60 * 1000);
  const requests = new WindowCounter(60 * 1000);

  const challenge = (error?: string) => {
    const parts = ['Bearer realm="parse-mcp"'];
    if (error) parts.push(`error="${error}"`);
    if (oauth) parts.push(`resource_metadata="${oauth.resourceMetadataUrl}"`);
    return parts.join(", ");
  };

  return async (req: AuthenticatedRequest, res: Response, next: NextFunction) => {
    const ip = req.ip || "unknown";
    let client: string | null = null;
    let role: Role | null = null;

    if (cfg.tokens.length === 0 && !oauth && cfg.allowNoAuth) {
      client = "anonymous";
      role = "rw"; // still capped by MCP_READ_ONLY
    } else {
      const header = req.headers.authorization || "";
      const match = /^Bearer\s+(\S+)\s*$/i.exec(header);
      const token = match ? match[1] : null;

      if (token && cfg.tokens.length > 0) {
        const member = findMemberByKey(cfg, token);
        if (member) {
          client = member.name;
          role = member.role;
        }
      }
      if (!client && token && oauth && token.startsWith("pmcp_at_")) {
        try {
          const info = await oauth.verifyAccessToken(token);
          client = String(info.extra?.member);
          role = info.extra?.role as Role;
        } catch {
          // falls through to 401 invalid_token
        }
      }

      if (!client || !role) {
        // A valid token always gets through, so a client behind a shared NAT
        // cannot lock its colleagues out. Repeated failures from an IP are
        // throttled (429) and logged; token entropy is what stops guessing.
        const failed = token ? failures.hit(ip) : 0;
        if (cfg.authFailureLimit > 0 && failed > cfg.authFailureLimit) {
          res.setHeader("Retry-After", String(failures.retryAfterSeconds(ip)));
          return jsonRpcError(res, 429, "Too many failed authentication attempts");
        }
        if (token) {
          console.error(
            JSON.stringify({ level: "warn", event: "auth_failed", ip, reason: "invalid_token", at: new Date().toISOString() })
          );
        }
        res.setHeader("WWW-Authenticate", challenge(token ? "invalid_token" : undefined));
        return jsonRpcError(res, 401, "Unauthorized");
      }
    }

    if (cfg.rateLimitPerMinute > 0) {
      const key = `${client}|${ip}`;
      if (requests.hit(key) > cfg.rateLimitPerMinute) {
        res.setHeader("Retry-After", String(requests.retryAfterSeconds(key)));
        return jsonRpcError(res, 429, "Rate limit exceeded");
      }
    }

    req.mcpClient = client;
    req.mcpRole = role;
    next();
  };
}
