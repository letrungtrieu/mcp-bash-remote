import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import express, { type Request, type Response } from "express";
import {
  mcpAuthRouter,
  getOAuthProtectedResourceMetadataUrl,
} from "@modelcontextprotocol/sdk/server/auth/router.js";
import { requireBearerAuth } from "@modelcontextprotocol/sdk/server/auth/middleware/bearerAuth.js";
import type {
  AuthorizationParams,
  OAuthServerProvider,
} from "@modelcontextprotocol/sdk/server/auth/provider.js";
import type { OAuthRegisteredClientsStore } from "@modelcontextprotocol/sdk/server/auth/clients.js";
import type { AuthInfo } from "@modelcontextprotocol/sdk/server/auth/types.js";
import {
  InvalidClientMetadataError,
  InvalidGrantError,
  InvalidRequestError,
  InvalidTargetError,
  InvalidTokenError,
} from "@modelcontextprotocol/sdk/server/auth/errors.js";
import type {
  OAuthClientInformationFull,
  OAuthTokenRevocationRequest,
  OAuthTokens,
} from "@modelcontextprotocol/sdk/shared/auth.js";

const DEFAULT_SCOPES = ["mcp:bash"];
const CONSENT_COOKIE_NAME = "mcp_oauth_csrf";
const CONSENT_TTL_MS = 5 * 60 * 1000;
const AUTH_CODE_TTL_MS = 60 * 1000;
const MAX_CONSENT_ATTEMPTS = 5;
const MAX_DCR_REDIRECT_URIS = 32;

const GOOGLE_REDIRECT_HOSTS = new Set([
  "oauth-redirect.googleusercontent.com",
  "oauth-redirect-sandbox.googleusercontent.com",
  "oauth-redirect-test.googleusercontent.com",
]);

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

export interface StaticOAuthClientConfig {
  clientId: string;
  clientSecret?: string;
  redirectUris: string[];
}

export interface OAuthSetupOptions {
  issuerOrigin: string;
  mcpPath: string;
  stateFilePath: string;
  password?: string;
  allowedRedirectOrigins: string[];
  accessTokenTtlSec: number;
  accessTokenGraceSec?: number;
  refreshTokenTtlSec: number;
  staticClient?: StaticOAuthClientConfig;
  log?: (message: string) => void;
}

interface StoredAccessToken {
  token: string;
  clientId: string;
  scopes: string[];
  resource: string;
  expiresAt: number; // unix seconds
  refreshToken?: string;
}

interface StoredRefreshToken {
  token: string;
  clientId: string;
  scopes: string[];
  resource: string;
  expiresAt: number; // unix seconds
}

interface PersistedOAuthState {
  version: 1;
  clients: Record<string, OAuthClientInformationFull>;
  accessTokens: Record<string, StoredAccessToken>;
  refreshTokens: Record<string, StoredRefreshToken>;
}

interface PendingConsent {
  requestId: string;
  csrfToken: string;
  otpCode?: string;
  client: OAuthClientInformationFull;
  params: AuthorizationParams;
  resolvedScopes: string[];
  resolvedResource: string;
  expiresAt: number; // unix ms
  attempts: number;
}

interface AuthCodeRecord {
  code: string;
  clientId: string;
  codeChallenge: string;
  redirectUri: string;
  scopes: string[];
  resource: string;
  expiresAt: number; // unix ms
}

function normalizeResourceUrl(value: string | URL): string {
  const text = String(value);
  const hashIdx = text.indexOf("#");
  const withoutHash = hashIdx === -1 ? text : text.slice(0, hashIdx);
  return withoutHash.replace(/\/$/, "");
}

function timingSafeEqualString(a: string, b: string): boolean {
  const aBuf = Buffer.from(a, "utf8");
  const bBuf = Buffer.from(b, "utf8");
  if (aBuf.length !== bBuf.length) {
    // Compare against itself to keep execution time balanced before returning false.
    crypto.timingSafeEqual(aBuf, aBuf);
    return false;
  }
  return crypto.timingSafeEqual(aBuf, bBuf);
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function parseCookies(cookieHeader: string | undefined): Record<string, string> {
  const result: Record<string, string> = {};
  if (!cookieHeader) return result;
  for (const part of cookieHeader.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    if (key) {
      result[key] = decodeURIComponent(val);
    }
  }
  return result;
}

function generateOtpCode(): string {
  const raw = crypto.randomBytes(4).toString("hex").toUpperCase();
  return `${raw.slice(0, 4)}-${raw.slice(4, 8)}`;
}

function normalizeOtpInput(value: string): string {
  return value.replace(/[\s-]+/g, "").toUpperCase();
}

export function isAllowedRedirectUri(
  uri: string,
  extraAllowedOrigins: string[]
): boolean {
  let parsed: URL;
  try {
    parsed = new URL(uri);
  } catch {
    return false;
  }

  // Official Google Gemini Connected Apps redirect URIs
  if (
    parsed.protocol === "https:" &&
    GOOGLE_REDIRECT_HOSTS.has(parsed.hostname) &&
    (parsed.pathname.startsWith("/r/") ||
      parsed.pathname.startsWith("/a/") ||
      parsed.pathname === "/r" ||
      parsed.pathname === "/a")
  ) {
    return true;
  }

  // Official Google Gemini Enterprise / Vertex AI redirect URI
  if (
    parsed.protocol === "https:" &&
    parsed.hostname === "vertexaisearch.cloud.google.com" &&
    parsed.pathname === "/oauth-redirect"
  ) {
    return true;
  }

  // Loopback URIs for local dev tools (MCP Inspector, Gemini CLI)
  if (
    (parsed.protocol === "http:" || parsed.protocol === "https:") &&
    LOOPBACK_HOSTS.has(parsed.hostname)
  ) {
    return true;
  }

  // Extra user-configured allowed origins / URL prefixes
  for (const entry of extraAllowedOrigins) {
    const trimmed = entry.trim();
    if (!trimmed) continue;
    try {
      const allowed = new URL(trimmed);
      if (allowed.protocol !== "https:" && !LOOPBACK_HOSTS.has(allowed.hostname)) {
        continue;
      }
      if (parsed.origin !== allowed.origin) continue;
      if (allowed.pathname === "/" || allowed.pathname === "") {
        return true;
      }
      const prefix = allowed.pathname.endsWith("/")
        ? allowed.pathname
        : `${allowed.pathname}/`;
      if (parsed.pathname === allowed.pathname || parsed.pathname.startsWith(prefix)) {
        return true;
      }
    } catch {
      continue;
    }
  }

  return false;
}

function redirectUriMatches(requested: string, registered: string): boolean {
  if (requested === registered) return true;
  let req: URL;
  let reg: URL;
  try {
    req = new URL(requested);
    reg = new URL(registered);
  } catch {
    return false;
  }
  if (!LOOPBACK_HOSTS.has(req.hostname) || !LOOPBACK_HOSTS.has(reg.hostname)) {
    return false;
  }
  return (
    req.protocol === reg.protocol &&
    req.hostname === reg.hostname &&
    req.pathname === reg.pathname &&
    req.search === reg.search
  );
}

class LocalOAuthStateStore {
  private readonly filePath: string;
  private readonly accessTokenGraceSec: number;
  private state: PersistedOAuthState;

  constructor(filePath: string, accessTokenGraceSec = 0) {
    this.filePath = filePath;
    this.accessTokenGraceSec = Math.max(0, Math.floor(accessTokenGraceSec));
    this.state = this.load();
    this.pruneExpired();
  }

  private emptyState(): PersistedOAuthState {
    return {
      version: 1,
      clients: {},
      accessTokens: {},
      refreshTokens: {},
    };
  }

  private load(): PersistedOAuthState {
    try {
      if (!fs.existsSync(this.filePath)) {
        return this.emptyState();
      }
      const raw = fs.readFileSync(this.filePath, "utf8");
      const parsed = JSON.parse(raw) as Partial<PersistedOAuthState>;
      return {
        version: 1,
        clients:
          parsed.clients && typeof parsed.clients === "object"
            ? parsed.clients
            : {},
        accessTokens:
          parsed.accessTokens && typeof parsed.accessTokens === "object"
            ? parsed.accessTokens
            : {},
        refreshTokens:
          parsed.refreshTokens && typeof parsed.refreshTokens === "object"
            ? parsed.refreshTokens
            : {},
      };
    } catch {
      return this.emptyState();
    }
  }

  private save(): void {
    const dir = path.dirname(this.filePath);
    fs.mkdirSync(dir, { recursive: true });
    const tmpPath = `${this.filePath}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(this.state, null, 2), {
      mode: 0o600,
    });
    fs.renameSync(tmpPath, this.filePath);
    try {
      fs.chmodSync(this.filePath, 0o600);
    } catch {
      // Ignore on filesystems that do not support chmod
    }
  }

  pruneExpired(): void {
    const nowSec = Math.floor(Date.now() / 1000);
    let dirty = false;
    for (const [token, rec] of Object.entries(this.state.accessTokens)) {
      if (rec.expiresAt + this.accessTokenGraceSec <= nowSec) {
        delete this.state.accessTokens[token];
        dirty = true;
      }
    }
    for (const [token, rec] of Object.entries(this.state.refreshTokens)) {
      if (rec.expiresAt <= nowSec) {
        delete this.state.refreshTokens[token];
        dirty = true;
      }
    }
    if (dirty && fs.existsSync(this.filePath)) {
      this.save();
    }
  }

  getClient(clientId: string): OAuthClientInformationFull | undefined {
    return this.state.clients[clientId];
  }

  saveClient(client: OAuthClientInformationFull): void {
    this.state.clients[client.client_id] = client;
    this.save();
  }

  saveAccessToken(record: StoredAccessToken): void {
    this.state.accessTokens[record.token] = record;
    this.save();
  }

  getAccessToken(token: string): StoredAccessToken | undefined {
    return this.state.accessTokens[token];
  }

  saveRefreshToken(record: StoredRefreshToken): void {
    this.state.refreshTokens[record.token] = record;
    this.save();
  }

  getRefreshToken(token: string): StoredRefreshToken | undefined {
    return this.state.refreshTokens[token];
  }

  revokeToken(clientId: string, token: string): void {
    let dirty = false;

    const accessRec = this.state.accessTokens[token];
    if (accessRec && accessRec.clientId === clientId) {
      delete this.state.accessTokens[token];
      dirty = true;
    }

    const refreshRec = this.state.refreshTokens[token];
    if (refreshRec && refreshRec.clientId === clientId) {
      delete this.state.refreshTokens[token];
      dirty = true;
      // Also invalidate access tokens issued under this refresh token.
      for (const [accTok, accRec] of Object.entries(this.state.accessTokens)) {
        if (accRec.clientId === clientId && accRec.refreshToken === token) {
          delete this.state.accessTokens[accTok];
        }
      }
    }

    if (dirty) {
      this.save();
    }
  }
}

function renderConsentPage(opts: {
  requestId: string;
  csrfToken: string;
  usePassword: boolean;
  errorMessage?: string;
}): string {
  const inputType = opts.usePassword ? "password" : "text";
  const placeholder = opts.usePassword ? "Password" : "Approval code";

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Approve</title>
  <style>
    :root { color-scheme: dark light; }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      display: grid;
      place-items: center;
      padding: 20px;
      font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: #0f172a;
      color: #e2e8f0;
    }
    .card {
      width: 100%;
      max-width: 360px;
      background: #1e293b;
      border: 1px solid #334155;
      border-radius: 14px;
      padding: 24px;
      box-shadow: 0 20px 50px rgba(0, 0, 0, 0.45);
    }
    .error {
      background: rgba(239, 68, 68, 0.14);
      border: 1px solid rgba(239, 68, 68, 0.5);
      color: #fecaca;
      border-radius: 8px;
      padding: 10px 12px;
      font-size: 13px;
      margin-bottom: 14px;
    }
    input[type="text"], input[type="password"] {
      width: 100%;
      padding: 10px 12px;
      border-radius: 8px;
      border: 1px solid #475569;
      background: #0f172a;
      color: #f8fafc;
      font-size: 14px;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      margin-bottom: 12px;
    }
    input:focus {
      outline: 2px solid #38bdf8;
      border-color: #38bdf8;
    }
    button {
      width: 100%;
      padding: 10px 14px;
      border-radius: 8px;
      border: 0;
      font-size: 14px;
      font-weight: 600;
      cursor: pointer;
      background: #0284c7;
      color: #ffffff;
    }
    button:hover { background: #0369a1; }
  </style>
</head>
<body>
  <main class="card">
    ${opts.errorMessage ? `<div class="error">${escapeHtml(opts.errorMessage)}</div>` : ""}
    <form method="POST" action="/oauth/consent" autocomplete="off">
      <input type="hidden" name="request_id" value="${escapeHtml(opts.requestId)}" />
      <input type="hidden" name="csrf_token" value="${escapeHtml(opts.csrfToken)}" />
      <input type="hidden" name="action" value="approve" />
      <input
        id="passcode"
        name="passcode"
        type="${inputType}"
        placeholder="${escapeHtml(placeholder)}"
        required
        autofocus
      />
      <button type="submit">Approve</button>
    </form>
  </main>
</body>
</html>`;
}

function renderStatusPage(title: string, message: string): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${escapeHtml(title)}</title>
  <style>
    body {
      margin: 0;
      min-height: 100vh;
      display: grid;
      place-items: center;
      padding: 20px;
      font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: #0f172a;
      color: #e2e8f0;
    }
    .card {
      max-width: 440px;
      width: 100%;
      background: #1e293b;
      border: 1px solid #334155;
      border-radius: 14px;
      padding: 24px;
    }
    h1 { margin: 0 0 8px; font-size: 18px; color: #f8fafc; }
    p { margin: 0; font-size: 14px; color: #cbd5e1; line-height: 1.5; }
  </style>
</head>
<body>
  <main class="card">
    <h1>${escapeHtml(title)}</h1>
    <p>${escapeHtml(message)}</p>
  </main>
</body>
</html>`;
}

function setSecurityHeaders(res: Response): void {
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("Pragma", "no-cache");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader(
    "Content-Security-Policy",
    "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'"
  );
}

/**
 * Supports RFC 6749 `client_secret_basic` in addition to the SDK's `client_secret_post`
 * by decoding `Authorization: Basic ...` into `req.body.client_id` / `req.body.client_secret`.
 */
function basicClientAuthToBody(): express.RequestHandler {
  const parseForm = express.urlencoded({ extended: false });
  return (req, res, next) => {
    const auth = req.headers.authorization;
    if (!auth || !auth.toLowerCase().startsWith("basic ")) {
      next();
      return;
    }

    parseForm(req, res, (err) => {
      if (err) {
        next(err);
        return;
      }
      try {
        const decoded = Buffer.from(auth.slice(6).trim(), "base64").toString("utf8");
        const sep = decoded.indexOf(":");
        if (sep !== -1) {
          const clientId = decodeURIComponent(decoded.slice(0, sep));
          const clientSecret = decodeURIComponent(decoded.slice(sep + 1));
          const body =
            req.body && typeof req.body === "object"
              ? (req.body as Record<string, unknown>)
              : {};
          if (!body.client_id && clientId) {
            body.client_id = clientId;
          }
          if (!body.client_secret && clientSecret) {
            body.client_secret = clientSecret;
          }
          req.body = body;
        }
      } catch {
        // Ignore malformed header; downstream clientAuth will return invalid_client.
      }
      next();
    });
  };
}

export interface MountedOAuthBundle {
  authRouter: express.Router;
  bearerAuthMiddleware: express.RequestHandler;
  issuerUrl: URL;
  resourceServerUrl: URL;
  resourceMetadataUrl: string;
}

export function createOAuthBundle(options: OAuthSetupOptions): MountedOAuthBundle {
  const issuerUrl = new URL(options.issuerOrigin);
  const resourceServerUrl = new URL(options.mcpPath, issuerUrl);
  const resourceMetadataUrl = getOAuthProtectedResourceMetadataUrl(resourceServerUrl);
  const normalizedExpectedResource = normalizeResourceUrl(resourceServerUrl);
  const isHttps = issuerUrl.protocol === "https:";
  const log = options.log ?? console.log;

  const accessTokenGraceSec = Math.max(
    0,
    Math.floor(options.accessTokenGraceSec ?? 120)
  );
  const store = new LocalOAuthStateStore(
    options.stateFilePath,
    accessTokenGraceSec
  );
  const pendingConsents = new Map<string, PendingConsent>();
  const authCodes = new Map<string, AuthCodeRecord>();

  const staticClientInfo: OAuthClientInformationFull | undefined =
    options.staticClient
      ? {
          client_id: options.staticClient.clientId,
          client_secret: options.staticClient.clientSecret,
          client_id_issued_at: Math.floor(Date.now() / 1000),
          client_secret_expires_at: options.staticClient.clientSecret ? 0 : undefined,
          redirect_uris: options.staticClient.redirectUris,
          token_endpoint_auth_method: options.staticClient.clientSecret
            ? "client_secret_post"
            : "none",
          grant_types: ["authorization_code", "refresh_token"],
          response_types: ["code"],
          client_name: "Static Configured Client",
        }
      : undefined;

  const pruneShortLived = () => {
    const now = Date.now();
    for (const [id, rec] of pendingConsents) {
      if (rec.expiresAt <= now) pendingConsents.delete(id);
    }
    for (const [code, rec] of authCodes) {
      if (rec.expiresAt <= now) authCodes.delete(code);
    }
  };

  const validateRequestedResource = (resource?: URL): string => {
    if (!resource) return normalizedExpectedResource;
    const normalized = normalizeResourceUrl(resource);
    if (normalized !== normalizedExpectedResource) {
      throw new InvalidTargetError(
        `Requested resource does not match this MCP server (${normalizedExpectedResource})`
      );
    }
    return normalized;
  };

  const clientsStore: OAuthRegisteredClientsStore = {
    getClient(clientId: string) {
      if (staticClientInfo && clientId === staticClientInfo.client_id) {
        return staticClientInfo;
      }
      return store.getClient(clientId);
    },

    registerClient(
      client: Omit<OAuthClientInformationFull, "client_id" | "client_id_issued_at">
    ) {
      const fullClient = client as OAuthClientInformationFull;
      if (!fullClient.redirect_uris || fullClient.redirect_uris.length === 0) {
        throw new InvalidClientMetadataError(
          "At least one redirect_uri is required"
        );
      }
      if (fullClient.redirect_uris.length > MAX_DCR_REDIRECT_URIS) {
        throw new InvalidClientMetadataError(
          `Too many redirect_uris (max ${MAX_DCR_REDIRECT_URIS})`
        );
      }
      for (const uri of fullClient.redirect_uris) {
        if (!isAllowedRedirectUri(uri, options.allowedRedirectOrigins)) {
          throw new InvalidClientMetadataError(
            `redirect_uri is not in allowlist: ${uri}`
          );
        }
      }

      store.saveClient(fullClient);
      log(
        `• OAuth DCR registered client ${fullClient.client_name ?? "unnamed"} (${fullClient.client_id}) with ${fullClient.redirect_uris.length} redirect_uri(s)`
      );
      return fullClient;
    },
  };

  const provider: OAuthServerProvider = {
    clientsStore,

    async authorize(
      client: OAuthClientInformationFull,
      params: AuthorizationParams,
      res: Response
    ): Promise<void> {
      pruneShortLived();

      if (!isAllowedRedirectUri(params.redirectUri, options.allowedRedirectOrigins)) {
        throw new InvalidRequestError("redirect_uri is not in allowlist");
      }

      const resolvedResource = validateRequestedResource(params.resource);
      const resolvedScopes =
        params.scopes && params.scopes.length > 0
          ? params.scopes
          : [...DEFAULT_SCOPES];

      const requestId = crypto.randomBytes(24).toString("hex");
      const csrfToken = crypto.randomBytes(24).toString("hex");
      const usePassword = Boolean(options.password);
      const otpCode = usePassword ? undefined : generateOtpCode();

      pendingConsents.set(requestId, {
        requestId,
        csrfToken,
        otpCode,
        client,
        params,
        resolvedScopes,
        resolvedResource,
        expiresAt: Date.now() + CONSENT_TTL_MS,
        attempts: 0,
      });

      const cookieParts = [
        `${CONSENT_COOKIE_NAME}=${encodeURIComponent(csrfToken)}`,
        "HttpOnly",
        "SameSite=Lax",
        "Path=/oauth/consent",
        `Max-Age=${Math.floor(CONSENT_TTL_MS / 1000)}`,
      ];
      if (isHttps) {
        cookieParts.push("Secure");
      }

      res.setHeader("Set-Cookie", cookieParts.join("; "));
      setSecurityHeaders(res);

      if (otpCode) {
        log(
          [
            "",
            "┌──────────────────────────────────────────────────────────────┐",
            "│ OAuth Authorization Request — Terminal Approval Code         │",
            `│ Client   : ${(client.client_name ?? client.client_id).slice(0, 48).padEnd(48)} │`,
            `│ Redirect : ${params.redirectUri.slice(0, 48).padEnd(48)} │`,
            `│ CODE     : ${otpCode.padEnd(48)} │`,
            "│ Expires  : 5 minutes                                         │",
            "└──────────────────────────────────────────────────────────────┘",
            "",
          ].join("\n")
        );
      } else {
        log(
          `• OAuth authorize requested by ${client.client_name ?? client.client_id} (awaiting OAUTH_PASSWORD consent)`
        );
      }

      res.status(200).type("html").send(
        renderConsentPage({
          requestId,
          csrfToken,
          usePassword,
        })
      );
    },

    async challengeForAuthorizationCode(
      client: OAuthClientInformationFull,
      authorizationCode: string
    ): Promise<string> {
      pruneShortLived();
      const record = authCodes.get(authorizationCode);
      if (!record || record.clientId !== client.client_id) {
        throw new InvalidGrantError("Invalid or expired authorization code");
      }
      return record.codeChallenge;
    },

    async exchangeAuthorizationCode(
      client: OAuthClientInformationFull,
      authorizationCode: string,
      _codeVerifier?: string,
      redirectUri?: string,
      resource?: URL
    ): Promise<OAuthTokens> {
      pruneShortLived();
      const record = authCodes.get(authorizationCode);
      // Authorization codes are strictly single-use.
      authCodes.delete(authorizationCode);

      if (!record || record.expiresAt <= Date.now()) {
        log(
          `✗ OAuth code exchange failed: invalid or expired authorization code (client=${client.client_id})`
        );
        throw new InvalidGrantError("Invalid or expired authorization code");
      }
      if (record.clientId !== client.client_id) {
        log(
          `✗ OAuth code exchange failed: client mismatch (req=${client.client_id}, owner=${record.clientId})`
        );
        throw new InvalidGrantError("Authorization code belongs to another client");
      }
      if (
        redirectUri !== undefined &&
        !redirectUriMatches(redirectUri, record.redirectUri)
      ) {
        log(
          `✗ OAuth code exchange failed: redirect_uri mismatch (client=${client.client_id})`
        );
        throw new InvalidGrantError("redirect_uri mismatch");
      }

      const resolvedResource = validateRequestedResource(resource);
      if (resolvedResource !== record.resource) {
        log(
          `✗ OAuth code exchange failed: resource mismatch (req=${resolvedResource}, expected=${record.resource})`
        );
        throw new InvalidTargetError("resource mismatch");
      }

      const nowSec = Math.floor(Date.now() / 1000);
      const accessToken = crypto.randomBytes(32).toString("base64url");
      const refreshToken = crypto.randomBytes(32).toString("base64url");

      store.saveRefreshToken({
        token: refreshToken,
        clientId: client.client_id,
        scopes: record.scopes,
        resource: resolvedResource,
        expiresAt: nowSec + options.refreshTokenTtlSec,
      });

      store.saveAccessToken({
        token: accessToken,
        clientId: client.client_id,
        scopes: record.scopes,
        resource: resolvedResource,
        expiresAt: nowSec + options.accessTokenTtlSec,
        refreshToken,
      });

      log(
        `✓ OAuth issued tokens for ${client.client_name ?? client.client_id} (access TTL ${options.accessTokenTtlSec}s)`
      );

      return {
        access_token: accessToken,
        token_type: "bearer",
        expires_in: options.accessTokenTtlSec,
        refresh_token: refreshToken,
        scope: record.scopes.join(" "),
      };
    },

    async exchangeRefreshToken(
      client: OAuthClientInformationFull,
      refreshToken: string,
      scopes?: string[],
      resource?: URL
    ): Promise<OAuthTokens> {
      store.pruneExpired();
      const existing = store.getRefreshToken(refreshToken);
      const nowSec = Math.floor(Date.now() / 1000);

      if (!existing) {
        log(
          `✗ OAuth refresh failed: refresh token not found or revoked (client=${client.client_id})`
        );
        throw new InvalidGrantError("Invalid or expired refresh token");
      }
      if (existing.expiresAt <= nowSec) {
        log(
          `✗ OAuth refresh failed: refresh token expired ${nowSec - existing.expiresAt}s ago (client=${client.client_id})`
        );
        throw new InvalidGrantError("Invalid or expired refresh token");
      }
      if (existing.clientId !== client.client_id) {
        log(
          `✗ OAuth refresh failed: client mismatch (req=${client.client_id}, owner=${existing.clientId})`
        );
        throw new InvalidGrantError("Refresh token belongs to another client");
      }

      const resolvedResource = validateRequestedResource(resource);
      if (resolvedResource !== existing.resource) {
        log(
          `✗ OAuth refresh failed: resource mismatch (req=${resolvedResource}, expected=${existing.resource})`
        );
        throw new InvalidTargetError("resource mismatch");
      }

      const cleanedScopes = scopes?.map((s) => s.trim()).filter(Boolean);
      const grantedScopes =
        cleanedScopes && cleanedScopes.length > 0
          ? cleanedScopes
          : existing.scopes;

      // Per Google Connected Apps Persistent Linking guidance:
      // DO NOT rotate the refresh token; keep the same token and extend its expiration.
      store.saveRefreshToken({
        ...existing,
        scopes: grantedScopes,
        expiresAt: nowSec + options.refreshTokenTtlSec,
      });

      const newAccessToken = crypto.randomBytes(32).toString("base64url");
      store.saveAccessToken({
        token: newAccessToken,
        clientId: client.client_id,
        scopes: grantedScopes,
        resource: resolvedResource,
        expiresAt: nowSec + options.accessTokenTtlSec,
        refreshToken: existing.token,
      });

      log(
        `✓ OAuth refreshed access token for ${client.client_name ?? client.client_id} (access TTL ${options.accessTokenTtlSec}s)`
      );

      return {
        access_token: newAccessToken,
        token_type: "bearer",
        expires_in: options.accessTokenTtlSec,
        refresh_token: existing.token,
        scope: grantedScopes.join(" "),
      };
    },

    async verifyAccessToken(token: string): Promise<AuthInfo> {
      const record = store.getAccessToken(token);
      if (!record) {
        log("✗ OAuth bearer rejected: unknown or revoked access token");
        throw new InvalidTokenError("Invalid or revoked access token");
      }
      const nowSec = Math.floor(Date.now() / 1000);
      const effectiveExpiresAt = record.expiresAt + accessTokenGraceSec;
      if (effectiveExpiresAt <= nowSec) {
        log(
          `✗ OAuth bearer rejected: access token expired ${nowSec - record.expiresAt}s ago (grace ${accessTokenGraceSec}s, client=${record.clientId})`
        );
        store.pruneExpired();
        throw new InvalidTokenError("Access token expired");
      }
      if (record.expiresAt <= nowSec) {
        log(
          `! OAuth bearer accepted within grace window (+${nowSec - record.expiresAt}s past expiry, client=${record.clientId})`
        );
      }
      return {
        token: record.token,
        clientId: record.clientId,
        scopes: record.scopes,
        expiresAt: effectiveExpiresAt,
        resource: new URL(record.resource),
      };
    },

    async revokeToken(
      client: OAuthClientInformationFull,
      request: OAuthTokenRevocationRequest
    ): Promise<void> {
      store.revokeToken(client.client_id, request.token);
      log(
        `• OAuth revoked token for ${client.client_name ?? client.client_id}`
      );
    },
  };

  const authRouter = express.Router();

  // Support client_secret_basic in addition to SDK's client_secret_post.
  const basicAuthCompat = basicClientAuthToBody();
  authRouter.use("/token", basicAuthCompat);
  authRouter.use("/revoke", basicAuthCompat);

  // Consent submission handler
  authRouter.post(
    "/oauth/consent",
    express.urlencoded({ extended: false }),
    (req: Request, res: Response) => {
      pruneShortLived();
      setSecurityHeaders(res);

      const body = (req.body ?? {}) as Record<string, string | undefined>;
      const requestId = body.request_id ?? "";
      const csrfToken = body.csrf_token ?? "";
      const action = body.action ?? "";
      const passcode = body.passcode ?? "";

      const pending = pendingConsents.get(requestId);
      if (!pending || pending.expiresAt <= Date.now()) {
        pendingConsents.delete(requestId);
        res
          .status(400)
          .type("html")
          .send(
            renderStatusPage(
              "Authorization Expired",
              "This authorization session has expired or is invalid. Please start again from your MCP client."
            )
          );
        return;
      }

      const cookies = parseCookies(req.headers.cookie);
      const cookieCsrf = cookies[CONSENT_COOKIE_NAME] ?? "";
      if (
        !csrfToken ||
        !cookieCsrf ||
        !timingSafeEqualString(csrfToken, pending.csrfToken) ||
        !timingSafeEqualString(cookieCsrf, pending.csrfToken)
      ) {
        res
          .status(403)
          .type("html")
          .send(
            renderStatusPage(
              "Invalid Session",
              "CSRF verification failed. Ensure cookies are enabled and restart authorization from your MCP client."
            )
          );
        return;
      }

      const clearCookie = () => {
        const parts = [
          `${CONSENT_COOKIE_NAME}=`,
          "HttpOnly",
          "SameSite=Lax",
          "Path=/oauth/consent",
          "Max-Age=0",
        ];
        if (isHttps) parts.push("Secure");
        res.setHeader("Set-Cookie", parts.join("; "));
      };

      if (action === "deny") {
        pendingConsents.delete(requestId);
        clearCookie();
        const redirect = new URL(pending.params.redirectUri);
        redirect.searchParams.set("error", "access_denied");
        redirect.searchParams.set("error_description", "User denied authorization");
        if (pending.params.state) {
          redirect.searchParams.set("state", pending.params.state);
        }
        log(
          `✗ OAuth authorization denied for ${pending.client.client_name ?? pending.client.client_id}`
        );
        res.redirect(302, redirect.href);
        return;
      }

      if (action !== "approve") {
        res
          .status(400)
          .type("html")
          .send(renderStatusPage("Invalid Request", "Unsupported consent action."));
        return;
      }

      const usePassword = Boolean(options.password);
      const verified = usePassword
        ? timingSafeEqualString(passcode, options.password!)
        : Boolean(
            pending.otpCode &&
              timingSafeEqualString(
                normalizeOtpInput(passcode),
                normalizeOtpInput(pending.otpCode)
              )
          );

      if (!verified) {
        pending.attempts += 1;
        const remaining = MAX_CONSENT_ATTEMPTS - pending.attempts;
        if (remaining <= 0) {
          pendingConsents.delete(requestId);
          clearCookie();
          log(
            `✗ OAuth consent locked out after ${MAX_CONSENT_ATTEMPTS} failed attempts (${pending.client.client_id})`
          );
          res
            .status(403)
            .type("html")
            .send(
              renderStatusPage(
                "Authorization Blocked",
                "Too many invalid attempts. Please restart the connection from your MCP client."
              )
            );
          return;
        }

        res.status(401).type("html").send(
          renderConsentPage({
            requestId: pending.requestId,
            csrfToken: pending.csrfToken,
            usePassword,
            errorMessage: `Invalid ${usePassword ? "password" : "approval code"}. ${remaining} attempt(s) remaining.`,
          })
        );
        return;
      }

      // Approved! Issue single-use authorization code and redirect back to client.
      pendingConsents.delete(requestId);
      clearCookie();

      const code = crypto.randomBytes(32).toString("base64url");
      authCodes.set(code, {
        code,
        clientId: pending.client.client_id,
        codeChallenge: pending.params.codeChallenge,
        redirectUri: pending.params.redirectUri,
        scopes: pending.resolvedScopes,
        resource: pending.resolvedResource,
        expiresAt: Date.now() + AUTH_CODE_TTL_MS,
      });

      const redirect = new URL(pending.params.redirectUri);
      redirect.searchParams.set("code", code);
      if (pending.params.state) {
        redirect.searchParams.set("state", pending.params.state);
      }

      log(
        `✓ OAuth approved for ${pending.client.client_name ?? pending.client.client_id}`
      );
      res.redirect(302, redirect.href);
    }
  );

  // Mount official MCP SDK OAuth 2.1 router:
  // - /.well-known/oauth-protected-resource/<mcpPath>
  // - /.well-known/oauth-authorization-server
  // - /register (DCR, client secrets do not auto-expire)
  // - /authorize (PKCE S256)
  // - /token (authorization_code & refresh_token)
  // - /revoke (RFC 7009)
  authRouter.use(
    mcpAuthRouter({
      provider,
      issuerUrl,
      resourceServerUrl,
      scopesSupported: DEFAULT_SCOPES,
      resourceName: "mcp-bash-remote",
      clientRegistrationOptions: {
        clientSecretExpirySeconds: 0,
      },
    })
  );

  // Fallback root Protected Resource Metadata endpoint for clients that probe
  // /.well-known/oauth-protected-resource directly without the resource path suffix.
  authRouter.get("/.well-known/oauth-protected-resource", (_req, res) => {
    res.setHeader("Access-Control-Allow-Origin", "*");
    res.status(200).json({
      resource: resourceServerUrl.href,
      authorization_servers: [issuerUrl.href],
      scopes_supported: DEFAULT_SCOPES,
      resource_name: "mcp-bash-remote",
    });
  });

  const bearerAuthMiddleware = requireBearerAuth({
    verifier: provider,
    resourceMetadataUrl,
    expectedResource: resourceServerUrl,
  });

  return {
    authRouter,
    bearerAuthMiddleware,
    issuerUrl,
    resourceServerUrl,
    resourceMetadataUrl,
  };
}
