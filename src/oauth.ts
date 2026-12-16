/**
 * OAuth 2.1 authorization server for the MCP endpoint, as required by the MCP
 * authorization spec. It exists for clients that cannot send a static header
 * (claude.ai / Claude Desktop custom connectors); Claude Code can send the
 * member's key directly as a bearer token.
 *
 * Login is a single page served by this server: the member pastes their
 * personal key (the same keys as MCP_AUTH_TOKEN_SHA256 / MCP_AUTH_TOKENS).
 * No identity provider, no outbound call.
 *
 * - Stateless: registered clients, pending logins, authorization codes, access
 *   and refresh tokens are AES-256-GCM sealed blobs (key derived from
 *   MCP_OAUTH_SECRET), so any replica serves any request and nothing is stored.
 * - Tokens carry the member name and a fingerprint of their key. Both are
 *   checked on every request: removing a member or rotating their key cuts
 *   their sessions at the next rollout; their role is always the current one.
 * - Sessions end MCP_OAUTH_MAX_SESSION after the key was pasted, refresh or not.
 * - MCP_OAUTH_NOT_BEFORE invalidates every token issued earlier.
 */

import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from "crypto";
import express, { Request, Response, Router } from "express";
import type { OAuthServerProvider, AuthorizationParams } from "@modelcontextprotocol/sdk/server/auth/provider.js";
import type { OAuthRegisteredClientsStore } from "@modelcontextprotocol/sdk/server/auth/clients.js";
import type { AuthInfo } from "@modelcontextprotocol/sdk/server/auth/types.js";
import type { OAuthClientInformationFull, OAuthTokens } from "@modelcontextprotocol/sdk/shared/auth.js";
import {
  InvalidClientMetadataError,
  InvalidGrantError,
  InvalidRequestError,
  InvalidTokenError,
} from "@modelcontextprotocol/sdk/server/auth/errors.js";
import { mcpAuthRouter } from "@modelcontextprotocol/sdk/server/auth/router.js";
import { rateLimit } from "express-rate-limit";
import type { Role } from "./roles.js";

// ============================================================================
// Configuration
// ============================================================================

/** Claude's OAuth callbacks (claude.ai web, Desktop and mobile apps). */
const DEFAULT_REDIRECT_URIS = [
  "https://claude.ai/api/mcp/auth_callback",
  "https://claude.com/api/mcp/auth_callback",
];

export interface OAuthConfig {
  publicUrl: URL;
  resourceUrl: URL;
  secret: string;
  redirectUris: Set<string>;
  allowLoopback: boolean;
  accessTokenTtl: number;
  refreshTokenTtl: number;
  /** Hard limit after the key was pasted: refreshing never extends a session past it. */
  maxSession: number;
  notBefore: number;
}

/** How the provider looks members up (backed by the static key list). */
export interface MemberDirectory {
  /** Member owning this key, or null (constant time). */
  byKey(key: string): { name: string; role: Role; fingerprint: string } | null;
  /** Current role and key fingerprint of a member, or null if removed. */
  byName(name: string): { role: Role; fingerprint: string } | null;
}

function envList(name: string): string[] {
  return (process.env[name] || "").split(/[,\n]/).map((s) => s.trim()).filter(Boolean);
}

function envSeconds(name: string, fallback: number): number {
  const n = parseInt(process.env[name] || "", 10);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}

/** Returns null when OAuth is disabled; throws on any misconfiguration. */
export function loadOAuthConfig(): OAuthConfig | null {
  if (!["1", "true", "yes", "on"].includes((process.env.MCP_OAUTH_ENABLED || "").toLowerCase())) {
    return null;
  }
  const errors: string[] = [];
  const publicUrlRaw = (process.env.MCP_PUBLIC_URL || "").trim().replace(/\/+$/, "");
  const secret = (process.env.MCP_OAUTH_SECRET || "").trim();

  if (!publicUrlRaw) errors.push("MCP_PUBLIC_URL is required when MCP_OAUTH_ENABLED=true");
  if (secret.length < 32) errors.push("MCP_OAUTH_SECRET is required: at least 32 random characters");

  let publicUrl: URL | null = null;
  if (publicUrlRaw) {
    try {
      publicUrl = new URL(publicUrlRaw);
      const local = ["localhost", "127.0.0.1"].includes(publicUrl.hostname);
      if (publicUrl.protocol !== "https:" && !local) errors.push("MCP_PUBLIC_URL must be https");
      if (publicUrl.pathname !== "/" || publicUrl.search || publicUrl.hash) {
        errors.push("MCP_PUBLIC_URL must be an origin, e.g. https://mcp.example.com");
      }
    } catch {
      errors.push("MCP_PUBLIC_URL is not a valid URL");
    }
  }

  const notBeforeRaw = (process.env.MCP_OAUTH_NOT_BEFORE || "").trim();
  const notBefore = notBeforeRaw ? Math.floor(new Date(notBeforeRaw).getTime() / 1000) : 0;
  if (notBeforeRaw && !Number.isFinite(notBefore)) errors.push("MCP_OAUTH_NOT_BEFORE is not an ISO date");

  if (errors.length > 0) {
    throw new Error(`Invalid OAuth configuration:\n  - ${errors.join("\n  - ")}`);
  }

  return {
    publicUrl: publicUrl!,
    resourceUrl: new URL("/mcp", publicUrl!),
    secret,
    redirectUris: new Set(
      process.env.MCP_OAUTH_REDIRECT_URIS === undefined ? DEFAULT_REDIRECT_URIS : envList("MCP_OAUTH_REDIRECT_URIS")
    ),
    allowLoopback: !["0", "false", "no", "off"].includes((process.env.MCP_OAUTH_ALLOW_LOOPBACK || "").toLowerCase()),
    accessTokenTtl: envSeconds("MCP_OAUTH_ACCESS_TOKEN_TTL", 3600),
    refreshTokenTtl: envSeconds("MCP_OAUTH_REFRESH_TOKEN_TTL", 30 * 24 * 3600),
    maxSession: envSeconds("MCP_OAUTH_MAX_SESSION", 30 * 24 * 3600),
    notBefore,
  };
}

// ============================================================================
// Sealed blobs (AES-256-GCM, purpose bound through AAD)
// ============================================================================

type Purpose = "client" | "login" | "code" | "access" | "refresh";
const PREFIX: Record<Purpose, string> = {
  client: "pmcp_c_",
  login: "pmcp_l_",
  code: "pmcp_ac_",
  access: "pmcp_at_",
  refresh: "pmcp_rt_",
};

const now = () => Math.floor(Date.now() / 1000);

class Sealer {
  private key: Buffer;

  constructor(secret: string) {
    this.key = Buffer.from(hkdfSync("sha256", secret, "parse-mcp", "oauth-seal-v1", 32));
  }

  seal(purpose: Purpose, payload: object): string {
    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", this.key, iv);
    cipher.setAAD(Buffer.from(purpose));
    const body = Buffer.concat([cipher.update(JSON.stringify(payload), "utf8"), cipher.final()]);
    return PREFIX[purpose] + Buffer.concat([iv, body, cipher.getAuthTag()]).toString("base64url");
  }

  /** Returns null for anything forged, tampered, of another purpose, or expired (`exp`). */
  open<T extends { exp?: number }>(purpose: Purpose, token: string): T | null {
    if (typeof token !== "string" || !token.startsWith(PREFIX[purpose]) || token.length > 4096) return null;
    try {
      const raw = Buffer.from(token.slice(PREFIX[purpose].length), "base64url");
      if (raw.length < 12 + 16 + 2) return null;
      const decipher = createDecipheriv("aes-256-gcm", this.key, raw.subarray(0, 12));
      decipher.setAAD(Buffer.from(purpose));
      decipher.setAuthTag(raw.subarray(raw.length - 16));
      const json = Buffer.concat([decipher.update(raw.subarray(12, raw.length - 16)), decipher.final()]);
      const payload = JSON.parse(json.toString("utf8")) as T;
      if (!payload || typeof payload !== "object") return null;
      // Client ids never expire; every other blob must carry a numeric, future exp.
      if (purpose === "client") {
        if (payload.exp !== undefined && !(Number.isFinite(payload.exp) && payload.exp >= now())) return null;
      } else if (!(Number.isFinite(payload.exp) && (payload.exp as number) >= now())) {
        return null;
      }
      return payload;
    } catch {
      return null;
    }
  }
}

/** Remembers used one-time ids until they expire (per process). */
class OneTimeIds {
  private used = new Map<string, number>();
  consume(id: string, exp: number): boolean {
    const t = now();
    for (const [k, e] of this.used) if (e < t) this.used.delete(k);
    if (this.used.has(id)) return false;
    this.used.set(id, exp);
    return true;
  }
}

// ============================================================================
// Login page
// ============================================================================

const escapeHtml = (s: string) =>
  s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);

function loginPage(opts: { pending: string; redirectHost: string; error?: string }) {
  return `<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex"><title>Parse MCP — connexion</title>
<style>
body{font:15px/1.5 system-ui,sans-serif;background:#f6f6f4;color:#1d1d1b;display:grid;place-items:center;min-height:100vh;margin:0}
main{background:#fff;border:1px solid #e2e2de;border-radius:10px;padding:28px;max-width:380px;width:calc(100% - 40px)}
h1{font-size:18px;margin:0 0 6px}p{margin:0 0 18px;color:#5b5b57}
label{display:block;font-weight:600;margin-bottom:6px}
input{width:100%;box-sizing:border-box;padding:10px;border:1px solid #c9c9c4;border-radius:6px;font:14px ui-monospace,monospace}
button{margin-top:14px;width:100%;padding:10px;border:0;border-radius:6px;background:#1d1d1b;color:#fff;font-weight:600;cursor:pointer}
.err{color:#b42318;margin:0 0 12px}.who{font-size:13px}
</style></head><body><main>
<h1>Parse MCP</h1>
<p class="who">Connexion d'un client MCP. Après validation, vous serez renvoyé vers <strong>${escapeHtml(opts.redirectHost)}</strong>.</p>
<p class="who">Ne collez votre clé que si vous venez de cliquer sur <strong>Connect</strong> vous-même. Personne ne vous la demandera par message.</p>
${opts.error ? `<p class="err">${escapeHtml(opts.error)}</p>` : ""}
<form method="post" action="/oauth/login">
<input type="hidden" name="pending" value="${escapeHtml(opts.pending)}">
<input type="text" name="username" autocomplete="username" value="parse-mcp" hidden>
<label for="key">Clé personnelle</label>
<input id="key" name="key" type="password" autocomplete="current-password" required autofocus>
<button type="submit">Se connecter</button>
</form></main></body></html>`;
}

// ============================================================================
// Provider
// ============================================================================

interface ClientBlob {
  ru: string[];
  n?: string;
  am?: string;
  cs?: string;
  cse?: number;
  gt?: string[];
  iat: number;
}
interface LoginBlob { c: string; r: string; cc: string; s?: string; exp: number }
interface CodeBlob { c: string; r: string; cc: string; sub: string; fp: string; jti: string; exp: number }
/** auth: when the member pasted their key; bounds the whole session. */
interface TokenBlob { sub: string; fp: string; c: string; aud: string; iat: number; auth: number; exp: number; jti?: string }

function isLoopback(uri: URL) {
  return uri.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(uri.hostname);
}

function log(event: string, fields: Record<string, unknown>) {
  const level = /denied|failed/.test(event) ? "warn" : "info";
  console.error(JSON.stringify({ level, event, ...fields, at: new Date().toISOString() }));
}

export class ParseMcpOAuthProvider implements OAuthServerProvider {
  private readonly sealer: Sealer;
  private usedCodes = new OneTimeIds();

  constructor(readonly cfg: OAuthConfig, private readonly members: MemberDirectory) {
    this.sealer = new Sealer(cfg.secret);
  }

  /** Current role of a token's member, or null if removed / key rotated. */
  private currentRole(sub: string, fp: string): Role | null {
    const m = this.members.byName(sub);
    return m && m.fingerprint === fp ? m.role : null;
  }

  redirectAllowed(uri: string): boolean {
    if (this.cfg.redirectUris.has(uri)) return true;
    try {
      const u = new URL(uri);
      return this.cfg.allowLoopback && isLoopback(u) && !u.username && !u.password && !u.hash;
    } catch {
      return false;
    }
  }

  get clientsStore(): OAuthRegisteredClientsStore {
    return {
      getClient: (clientId: string) => {
        const b = this.sealer.open<ClientBlob & { exp?: number }>("client", clientId);
        if (!b) return undefined;
        // Re-checked on every use: tightening the allow-list disables existing clients.
        const redirect_uris = b.ru.filter((u) => this.redirectAllowed(u));
        if (redirect_uris.length === 0) return undefined;
        return {
          client_id: clientId,
          client_id_issued_at: b.iat,
          client_name: b.n,
          redirect_uris,
          token_endpoint_auth_method: b.am,
          client_secret: b.cs,
          client_secret_expires_at: b.cse,
          grant_types: b.gt,
          response_types: ["code"],
        } as OAuthClientInformationFull;
      },
      registerClient: (client) => {
        const bad = client.redirect_uris.filter((u) => !this.redirectAllowed(String(u)));
        if (bad.length > 0) {
          log("oauth_register_denied", {
            client_name: client.client_name?.slice(0, 100),
            redirect_uris: bad.slice(0, 5).map((u) => String(u).slice(0, 200)),
          });
          throw new InvalidClientMetadataError(`redirect_uri not allowed on this server: ${bad.join(", ")}`);
        }
        const blob: ClientBlob = {
          ru: client.redirect_uris.map(String),
          n: client.client_name?.slice(0, 100),
          am: client.token_endpoint_auth_method,
          cs: client.client_secret,
          cse: client.client_secret_expires_at,
          gt: client.grant_types,
          iat: now(),
        };
        log("oauth_client_registered", { client_name: blob.n, redirect_uris: blob.ru });
        return { ...client, client_id: this.sealer.seal("client", blob), client_id_issued_at: blob.iat };
      },
    };
  }

  private checkResource(resource?: URL) {
    if (resource && resource.href.replace(/\/+$/, "") !== this.cfg.resourceUrl.href.replace(/\/+$/, "")) {
      throw new InvalidRequestError(`Unknown resource: ${resource.href}`);
    }
  }

  /** GET /authorize (validated by the SDK): show the key page. */
  async authorize(client: OAuthClientInformationFull, params: AuthorizationParams, res: Response): Promise<void> {
    this.checkResource(params.resource);
    const pending = this.sealer.seal("login", {
      c: client.client_id,
      r: params.redirectUri,
      cc: params.codeChallenge,
      s: params.state,
      exp: now() + 600,
    } satisfies LoginBlob);
    this.renderLogin(res, 200, pending, client, params.redirectUri);
  }

  private renderLogin(res: Response, status: number, pending: string, client: OAuthClientInformationFull, redirectUri: string, error?: string) {
    res
      .status(status)
      .setHeader("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")
      .type("html")
      .send(loginPage({ pending, redirectHost: new URL(redirectUri).host, error }));
  }

  /** POST /oauth/login: personal key → authorization code → client redirect. */
  private loginRouter(): Router {
    const router = express.Router();
    router.post(
      "/oauth/login",
      rateLimit({ windowMs: 15 * 60 * 1000, limit: 20, standardHeaders: true, legacyHeaders: false }),
      express.urlencoded({ extended: false, limit: "8kb" }),
      async (req: Request, res: Response) => {
        res.setHeader("Cache-Control", "no-store");
        const pending = String(req.body?.pending || "");
        const p = this.sealer.open<LoginBlob>("login", pending);
        if (!p) {
          res.status(400).type("text/plain").send("Connexion expirée. Relancez-la depuis votre client MCP.");
          return;
        }
        const client = await this.clientsStore.getClient(p.c);
        if (!client || !client.redirect_uris.includes(p.r)) {
          res.status(400).type("text/plain").send("Ce client n'est plus autorisé.");
          return;
        }
        const member = this.members.byKey(String(req.body?.key || "").trim());
        if (!member) {
          log("oauth_login_failed", { client: client.client_name, ip: req.ip });
          this.renderLogin(res, 401, pending, client, p.r, "Clé invalide.");
          return;
        }
        log("oauth_login", { member: member.name, role: member.role, client: client.client_name, ip: req.ip });
        const code = this.sealer.seal("code", {
          c: p.c,
          r: p.r,
          cc: p.cc,
          sub: member.name,
          fp: member.fingerprint,
          jti: randomBytes(12).toString("base64url"),
          exp: now() + 60,
        } satisfies CodeBlob);
        const back = new URL(p.r);
        back.searchParams.set("code", code);
        if (p.s) back.searchParams.set("state", p.s);
        res.redirect(303, back.href);
      }
    );
    return router;
  }

  private openCode(client: OAuthClientInformationFull, code: string): CodeBlob {
    const b = this.sealer.open<CodeBlob>("code", code);
    if (!b || b.c !== client.client_id) throw new InvalidGrantError("Invalid or expired authorization code");
    return b;
  }

  async challengeForAuthorizationCode(client: OAuthClientInformationFull, code: string): Promise<string> {
    return this.openCode(client, code).cc;
  }

  private issue(sub: string, fp: string, clientId: string, auth: number): OAuthTokens {
    if (!Number.isFinite(auth)) throw new InvalidGrantError("Session expired: paste your key again");
    const iat = now();
    const end = auth + this.cfg.maxSession;
    if (end <= iat) throw new InvalidGrantError("Session expired: paste your key again");
    const aud = this.cfg.resourceUrl.href;
    const accessExp = Math.min(iat + this.cfg.accessTokenTtl, end);
    return {
      access_token: this.sealer.seal("access", { sub, fp, c: clientId, aud, iat, auth, exp: accessExp } satisfies TokenBlob),
      token_type: "Bearer",
      expires_in: accessExp - iat,
      refresh_token: this.sealer.seal("refresh", {
        sub,
        fp,
        c: clientId,
        aud,
        iat,
        auth,
        exp: Math.min(iat + this.cfg.refreshTokenTtl, end),
        jti: randomBytes(12).toString("base64url"),
      } satisfies TokenBlob),
    };
  }

  async exchangeAuthorizationCode(
    client: OAuthClientInformationFull,
    code: string,
    _codeVerifier?: string,
    redirectUri?: string,
    resource?: URL
  ): Promise<OAuthTokens> {
    this.checkResource(resource);
    const b = this.openCode(client, code);
    if (redirectUri !== undefined && redirectUri !== b.r) throw new InvalidGrantError("redirect_uri mismatch");
    if (!this.usedCodes.consume(b.jti, b.exp)) throw new InvalidGrantError("Authorization code already used");
    if (!this.currentRole(b.sub, b.fp)) throw new InvalidGrantError("Member no longer allowed");
    return this.issue(b.sub, b.fp, client.client_id, now());
  }

  async exchangeRefreshToken(
    client: OAuthClientInformationFull,
    refreshToken: string,
    _scopes?: string[],
    resource?: URL
  ): Promise<OAuthTokens> {
    this.checkResource(resource);
    const b = this.sealer.open<TokenBlob>("refresh", refreshToken);
    if (!b || b.c !== client.client_id || typeof b.auth !== "number" || !(b.iat >= this.cfg.notBefore)) {
      throw new InvalidGrantError("Invalid or expired refresh token");
    }
    if (!this.currentRole(b.sub, b.fp)) throw new InvalidGrantError("Member no longer allowed");
    return this.issue(b.sub, b.fp, client.client_id, b.auth);
  }

  async verifyAccessToken(token: string): Promise<AuthInfo> {
    const b = this.sealer.open<TokenBlob>("access", token);
    if (
      !b ||
      b.aud !== this.cfg.resourceUrl.href ||
      !(b.iat >= this.cfg.notBefore) ||
      typeof b.auth !== "number" ||
      b.auth + this.cfg.maxSession < now()
    ) {
      throw new InvalidTokenError("Invalid or expired access token");
    }
    const role = this.currentRole(b.sub, b.fp);
    if (!role) throw new InvalidTokenError("Member no longer allowed");
    return { token, clientId: b.c, scopes: [], expiresAt: b.exp, resource: this.cfg.resourceUrl, extra: { member: b.sub, role } };
  }

  /** URL advertised in WWW-Authenticate so clients discover the authorization server. */
  get resourceMetadataUrl(): string {
    return new URL("/.well-known/oauth-protected-resource/mcp", this.cfg.publicUrl).href;
  }

  /** All OAuth endpoints: metadata, /authorize, /token, /register, /oauth/login. */
  router(): Router {
    const router = express.Router();
    router.use(
      mcpAuthRouter({
        provider: this,
        issuerUrl: this.cfg.publicUrl,
        resourceServerUrl: this.cfg.resourceUrl,
        resourceName: "Parse MCP Server",
      })
    );
    // Some clients look the resource metadata up at the root.
    router.get("/.well-known/oauth-protected-resource", (_req, res) => {
      res.json({
        resource: this.cfg.resourceUrl.href,
        authorization_servers: [this.cfg.publicUrl.href],
        resource_name: "Parse MCP Server",
      });
    });
    router.use(this.loginRouter());
    return router;
  }
}
