import { execFile } from "node:child_process";
import crypto from "node:crypto";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import express from "express";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { z } from "zod";
import {
  startTailscaleFunnel,
  type TailscaleFunnelHandle,
} from "./tailscale.js";
import {
  createOAuthBundle,
  type MountedOAuthBundle,
  type StaticOAuthClientConfig,
} from "./oauth.js";
import fs from "node:fs";
import { MediaTokenStore, prepareLocalImage, type ImageToolConfig } from "./image.js";

const execFileAsync = promisify(execFile);

function envStr(name: string): string | undefined {
  const val = process.env[name]?.trim();
  return val ? val : undefined;
}

function envPositiveInt(name: string, fallback: number): number {
  const raw = envStr(name);
  if (!raw) return fallback;
  const parsed = Number(raw);
  return Number.isFinite(parsed) && parsed > 0 ? Math.floor(parsed) : fallback;
}

function envNonNegativeInt(name: string, fallback: number): number {
  const raw = envStr(name);
  if (!raw) return fallback;
  const parsed = Number(raw);
  return Number.isFinite(parsed) && parsed >= 0 ? Math.floor(parsed) : fallback;
}

function envCsv(name: string): string[] {
  const raw = envStr(name);
  if (!raw) return [];
  return raw
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
}

const PORT = envPositiveInt("PORT", 8767);
const rawWorkspaceDir = envStr("WORKSPACE_DIR");
const WORKSPACE_DIR = path.resolve(
  rawWorkspaceDir
    ? rawWorkspaceDir.replace(/^~(?=$|\/)/, os.homedir())
    : os.homedir()
);
const CMD_TIMEOUT_MS = envPositiveInt("CMD_TIMEOUT_MS", 15_000);
const IMAGE_ALLOWED_DIRS = envCsv("IMAGE_ALLOWED_DIRS");
const IMAGE_MAX_BYTES = envPositiveInt("IMAGE_MAX_BYTES", 15 * 1024 * 1024);
const IMAGE_URL_TTL_SEC = envPositiveInt("IMAGE_URL_TTL_SEC", 300);
const IMAGE_CONFIG: ImageToolConfig = {
  workspaceDir: WORKSPACE_DIR,
  extraAllowedDirs: IMAGE_ALLOWED_DIRS,
  maxBytes: IMAGE_MAX_BYTES,
  defaultTtlSec: IMAGE_URL_TTL_SEC,
};
const mediaTokens = new MediaTokenStore();
const LOG_OUTPUT = envStr("LOG_OUTPUT") === "1";
const TAILSCALE_FUNNEL =
  envStr("TAILSCALE_FUNNEL") !== "0" &&
  envStr("TAILSCALE_FUNNEL") !== "false";
const TAILSCALE_HTTPS_PORT = envPositiveInt("TAILSCALE_HTTPS_PORT", 443);

const rawAuthMode = (envStr("AUTH_MODE") ?? "oauth").toLowerCase();
if (rawAuthMode !== "oauth" && rawAuthMode !== "secret") {
  console.error(
    `Invalid AUTH_MODE=${JSON.stringify(rawAuthMode)}. Expected "oauth" or "secret".`
  );
  process.exit(1);
}
const AUTH_MODE: "oauth" | "secret" = rawAuthMode;

const MCP_SECRET =
  envStr("MCP_SECRET") ?? crypto.randomBytes(24).toString("hex");
const PUBLIC_ORIGIN = envStr("PUBLIC_ORIGIN")?.replace(/\/+$/, "");
let activePublicOrigin: string | null = PUBLIC_ORIGIN ?? null;
const OAUTH_PASSWORD = envStr("OAUTH_PASSWORD");
const OAUTH_STATE_FILE = path.resolve(
  envStr("OAUTH_STATE_FILE") ?? path.join(process.cwd(), ".oauth-state.json")
);
const OAUTH_ALLOWED_REDIRECT_ORIGINS = envCsv("OAUTH_ALLOWED_REDIRECT_ORIGINS");
const OAUTH_ACCESS_TOKEN_TTL_SEC = envPositiveInt(
  "OAUTH_ACCESS_TOKEN_TTL_SEC",
  3600
);
const OAUTH_ACCESS_TOKEN_GRACE_SEC = envNonNegativeInt(
  "OAUTH_ACCESS_TOKEN_GRACE_SEC",
  120
);
const OAUTH_REFRESH_TOKEN_TTL_SEC = envPositiveInt(
  "OAUTH_REFRESH_TOKEN_TTL_SEC",
  30 * 24 * 60 * 60
);
const OAUTH_CLIENT_ID = envStr("OAUTH_CLIENT_ID");
const OAUTH_CLIENT_SECRET = envStr("OAUTH_CLIENT_SECRET");
const OAUTH_CLIENT_REDIRECT_URIS = envCsv("OAUTH_CLIENT_REDIRECT_URIS");

const MAX_OUTPUT_CHARS = 30_000;

let callSeq = 0;

const color = {
  reset: "\x1b[0m",
  dim: "\x1b[2m",
  cyan: "\x1b[36m",
  green: "\x1b[32m",
  red: "\x1b[31m",
  yellow: "\x1b[33m",
};

function ts(): string {
  return new Date().toLocaleTimeString("en-GB", { hour12: false });
}

function resolveSafeCwd(subdir?: string): string {
  if (!subdir) return WORKSPACE_DIR;
  const target = path.resolve(WORKSPACE_DIR, subdir);
  const rel = path.relative(WORKSPACE_DIR, target);
  if (rel.startsWith("..") || path.isAbsolute(rel)) {
    throw new Error("subdir must stay inside WORKSPACE_DIR");
  }
  return target;
}

function truncate(text: string): string {
  if (text.length <= MAX_OUTPUT_CHARS) return text;
  return `${text.slice(0, MAX_OUTPUT_CHARS)}\n\n...[truncated ${text.length - MAX_OUTPUT_CHARS} chars]`;
}

function createMcpServer(): McpServer {
  const server = new McpServer(
    {
      name: "mcp-bash-remote",
      version: "1.0.0",
    },
    {
      instructions: `Remote bash workspace server anchored at ${WORKSPACE_DIR}. Provides shell access inside the local workspace for inspecting files, searching code, checking git state, running developer commands, and viewing local images/screenshots via read_image (allowed in ${WORKSPACE_DIR} and /tmp by default). Prefer read-only inspection commands unless the user explicitly asks to modify files or run mutating commands.`,
    }
  );

  server.registerTool(
    "bash",
    {
      title: "Run Bash Command",
      description: `Run a bash command inside the local project workspace (${WORKSPACE_DIR}). Use this to inspect files, search with rg/grep, check git status, or execute build/test commands.`,
      inputSchema: {
        command: z.string().min(1).describe("The bash command to execute"),
        subdir: z
          .string()
          .optional()
          .describe("Optional relative subdirectory inside the workspace"),
      },
      annotations: {
        title: "Run Bash Command",
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: true,
      },
    },
    async ({ command, subdir }) => {
      const id = ++callSeq;
      const startedAt = performance.now();

      let cwd: string;
      try {
        cwd = resolveSafeCwd(subdir);
      } catch (err) {
        console.log(
          `${color.dim}[${ts()}]${color.reset} ${color.red}✗ #${id} BLOCKED${color.reset} subdir=${JSON.stringify(subdir)} cmd=${JSON.stringify(command)}`
        );
        return {
          isError: true,
          content: [{ type: "text", text: (err as Error).message }],
        };
      }

      const relCwd = path.relative(WORKSPACE_DIR, cwd) || ".";
      console.log(
        `${color.dim}[${ts()}]${color.reset} ${color.cyan}▶ #${id} bash${color.reset} ${color.dim}(cwd: ${relCwd})${color.reset}\n  $ ${command}`
      );

      try {
        const { stdout, stderr } = await execFileAsync("bash", ["-c", command], {
          cwd,
          timeout: CMD_TIMEOUT_MS,
          maxBuffer: 4 * 1024 * 1024,
        });

        const output = [
          stdout ? `STDOUT:\n${stdout}` : "",
          stderr ? `STDERR:\n${stderr}` : "",
        ]
          .filter(Boolean)
          .join("\n\n");

        const ms = Math.round(performance.now() - startedAt);
        console.log(
          `${color.dim}[${ts()}]${color.reset} ${color.green}✓ #${id} OK${color.reset} ${color.dim}(${ms}ms, ${output.length} chars)${color.reset}`
        );

        if (LOG_OUTPUT && output) {
          const preview =
            output.length > 500 ? `${output.slice(0, 500)}...` : output;
          console.log(`${color.dim}${preview}${color.reset}`);
        }

        return {
          content: [{ type: "text", text: truncate(output || "(no output)") }],
        };
      } catch (err) {
        const e = err as Error & {
          code?: number | string;
          stdout?: string;
          stderr?: string;
          killed?: boolean;
        };

        const ms = Math.round(performance.now() - startedAt);
        const status = e.killed ? "TIMEOUT" : `EXIT ${e.code ?? "unknown"}`;
        console.log(
          `${color.dim}[${ts()}]${color.reset} ${color.red}✗ #${id} ${status}${color.reset} ${color.dim}(${ms}ms)${color.reset}`
        );

        const parts = [
          e.killed ? `Command timed out after ${CMD_TIMEOUT_MS}ms.` : "",
          `Exit code: ${e.code ?? "unknown"}`,
          e.stdout ? `STDOUT:\n${e.stdout}` : "",
          e.stderr ? `STDERR:\n${e.stderr}` : "",
          !e.stdout && !e.stderr ? e.message : "",
        ].filter(Boolean);

        return {
          isError: true,
          content: [{ type: "text", text: truncate(parts.join("\n\n")) }],
        };
      }
    }
  );

  server.registerTool(
    "read_image",
    {
      title: "Read Local Image URL",
      description: `Expose a local image (PNG, JPEG, WebP, GIF) from ${WORKSPACE_DIR} or /tmp (and any IMAGE_ALLOWED_DIRS) via a temporary signed HTTPS URL on this server (default TTL ${IMAGE_URL_TTL_SEC}s) and return the link as plain text.`,
      inputSchema: {
        path: z
          .string()
          .min(1)
          .describe(
            "Image file path (relative to workspace or absolute path inside workspace or /tmp)"
          ),
        ttl_sec: z
          .number()
          .int()
          .min(30)
          .max(1800)
          .optional()
          .describe(
            `Optional link lifetime in seconds (30..1800, default: ${IMAGE_URL_TTL_SEC})`
          ),
      },
      annotations: {
        title: "Read Local Image URL",
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: false,
      },
    },
    async ({ path: imagePath, ttl_sec }) => {
      const id = ++callSeq;
      const startedAt = performance.now();
      console.log(
        `${color.dim}[${ts()}]${color.reset} ${color.cyan}▶ #${id} read_image${color.reset} ${imagePath}`
      );
      try {
        const origin = activePublicOrigin ?? `http://127.0.0.1:${PORT}`;
        const prepared = await prepareLocalImage(imagePath, IMAGE_CONFIG);
        const ttl = ttl_sec ?? IMAGE_CONFIG.defaultTtlSec;
        const { token } = mediaTokens.create(prepared, ttl);
        const url = `${origin}/media/${token}`;
        const ms = Math.round(performance.now() - startedAt);
        const dims =
          prepared.width && prepared.height
            ? `${prepared.width}x${prepared.height}, `
            : "";
        const kb = (prepared.bytes / 1024).toFixed(1);
        console.log(
          `${color.dim}[${ts()}]${color.reset} ${color.green}✓ #${id} OK${color.reset} ${color.dim}(${ms}ms, ${dims}${kb} KB, ttl=${ttl}s)${color.reset}`
        );
        return {
          content: [
            {
              type: "text",
              text: [
                `URL: ${url}`,
                `Path: ${prepared.realPath}`,
                `Info: ${dims}${kb} KB, ${prepared.mimeType}`,
                `Expires in: ${ttl}s`,
              ].join("\n"),
            },
          ],
        };
      } catch (err) {
        const ms = Math.round(performance.now() - startedAt);
        const message = (err as Error).message;
        console.log(
          `${color.dim}[${ts()}]${color.reset} ${color.red}✗ #${id} ERR${color.reset} ${color.dim}(${ms}ms)${color.reset} ${message}`
        );
        return {
          isError: true,
          content: [{ type: "text", text: message }],
        };
      }
    }
  );

  return server;
}

const app = express();
// Behind Tailscale Funnel / reverse proxy on loopback, trust 1 proxy hop for express-rate-limit.
app.set("trust proxy", 1);
app.use(express.json({ limit: "1mb" }));

const MCP_PATH = AUTH_MODE === "oauth" ? "/mcp" : `/mcp/${MCP_SECRET}`;

function isOAuthDiagnosticPath(reqPath: string): boolean {
  return (
    reqPath.startsWith("/.well-known/") ||
    reqPath === "/register" ||
    reqPath === "/authorize" ||
    reqPath === "/token" ||
    reqPath === "/revoke" ||
    reqPath === "/oauth/consent"
  );
}

function extractSafeErrorSummary(payload: unknown): string | undefined {
  if (!payload || typeof payload !== "object") return undefined;
  const obj = payload as Record<string, unknown>;
  if (typeof obj.error === "string") {
    const desc =
      typeof obj.error_description === "string" && obj.error_description
        ? `: ${obj.error_description}`
        : "";
    return `${obj.error}${desc}`.slice(0, 160);
  }
  if (obj.error && typeof obj.error === "object") {
    const rpcErr = obj.error as Record<string, unknown>;
    const code = rpcErr.code !== undefined ? `[${String(rpcErr.code)}] ` : "";
    const msg = typeof rpcErr.message === "string" ? rpcErr.message : "";
    const combined = `${code}${msg}`.trim();
    return combined ? combined.slice(0, 160) : undefined;
  }
  return undefined;
}

function getAuthSchemeTag(authHeader: string | undefined): string {
  if (!authHeader) return "none";
  const spaceIdx = authHeader.indexOf(" ");
  const scheme = (spaceIdx === -1 ? authHeader : authHeader.slice(0, spaceIdx)).trim();
  return scheme || "unknown";
}

// Diagnostic HTTP logger for OAuth lifecycle requests and all non-2xx responses.
// Never logs tokens, secrets, authorization codes, or passcodes.
app.use((req, res, next) => {
  const startedAt = performance.now();
  // Capture full path before nested routers strip mount prefixes from req.path.
  const reqPath = req.path;
  let errorSummary: string | undefined;

  const origJson = res.json.bind(res);
  res.json = ((body: unknown) => {
    if (res.statusCode >= 400) {
      errorSummary = extractSafeErrorSummary(body);
    }
    return origJson(body);
  }) as typeof res.json;

  res.on("finish", () => {
    const status = res.statusCode;
    const isOAuthPath = isOAuthDiagnosticPath(reqPath);
    const isError = status >= 400;
    if (!isError && !isOAuthPath) return;

    const ms = Math.round(performance.now() - startedAt);
    const safePath =
      AUTH_MODE === "secret" && reqPath === MCP_PATH
        ? "/mcp/<secret>"
        : reqPath.startsWith("/media/")
          ? "/media/<token>"
          : reqPath;
    const uaRaw = req.get("user-agent") ?? "";
    const ua = uaRaw.length > 48 ? `${uaRaw.slice(0, 48)}...` : uaRaw;

    const details: string[] = [`${ms}ms`];
    const body =
      req.body && typeof req.body === "object"
        ? (req.body as Record<string, unknown>)
        : undefined;
    if (reqPath === "/token" && typeof body?.grant_type === "string") {
      details.push(`grant=${body.grant_type}`);
    }
    if (reqPath === "/revoke" && typeof body?.token_type_hint === "string") {
      details.push(`hint=${body.token_type_hint}`);
    }
    const authTag = getAuthSchemeTag(req.headers.authorization);
    if (authTag !== "none" || reqPath === MCP_PATH || reqPath === "/token" || reqPath === "/revoke") {
      details.push(`auth=${authTag}`);
    }
    if (ua) {
      details.push(`ua=${JSON.stringify(ua)}`);
    }
    if (errorSummary) {
      details.push(`err=${JSON.stringify(errorSummary)}`);
    }

    const isExpected405 = status === 405 && reqPath === MCP_PATH;
    const badge =
      isError && !isExpected405
        ? `${color.red}✗ HTTP${color.reset}`
        : `${color.dim}• HTTP${color.reset}`;
    const statusText =
      isError && !isExpected405
        ? `${color.red}${status}${color.reset}`
        : `${color.dim}${status}${color.reset}`;

    console.log(
      `${color.dim}[${ts()}]${color.reset} ${badge} ${req.method} ${safePath} -> ${statusText} ${color.dim}(${details.join(", ")})${color.reset}`
    );
  });

  next();
});

// Lightweight CORS handler for browser-based MCP clients (e.g. MCP Inspector)
const mcpCors: express.RequestHandler = (req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "POST, GET, DELETE, OPTIONS");
  res.setHeader(
    "Access-Control-Allow-Headers",
    "Authorization, Content-Type, Accept, Mcp-Session-Id, Mcp-Protocol-Version"
  );
  res.setHeader(
    "Access-Control-Expose-Headers",
    "WWW-Authenticate, Mcp-Session-Id"
  );
  if (req.method === "OPTIONS") {
    res.status(204).end();
    return;
  }
  next();
};

let oauthBundle: MountedOAuthBundle | null = null;

function buildStaticClientConfig(): StaticOAuthClientConfig | undefined {
  if (!OAUTH_CLIENT_ID) return undefined;
  if (OAUTH_CLIENT_REDIRECT_URIS.length === 0) {
    console.warn(
      `${color.yellow}[${ts()}] ! OAUTH_CLIENT_ID is set without OAUTH_CLIENT_REDIRECT_URIS; static client authorization will reject unregistered redirect URIs.${color.reset}`
    );
  }
  return {
    clientId: OAUTH_CLIENT_ID,
    clientSecret: OAUTH_CLIENT_SECRET,
    redirectUris: OAUTH_CLIENT_REDIRECT_URIS,
  };
}

function initializeOAuth(origin: string): MountedOAuthBundle {
  oauthBundle = createOAuthBundle({
    issuerOrigin: origin,
    mcpPath: MCP_PATH,
    stateFilePath: OAUTH_STATE_FILE,
    password: OAUTH_PASSWORD,
    allowedRedirectOrigins: OAUTH_ALLOWED_REDIRECT_ORIGINS,
    accessTokenTtlSec: OAUTH_ACCESS_TOKEN_TTL_SEC,
    accessTokenGraceSec: OAUTH_ACCESS_TOKEN_GRACE_SEC,
    refreshTokenTtlSec: OAUTH_REFRESH_TOKEN_TTL_SEC,
    staticClient: buildStaticClientConfig(),
    log: (msg) => {
      if (msg.includes("\n")) {
        console.log(`${color.yellow}${msg}${color.reset}`);
      } else {
        console.log(`${color.dim}[${ts()}]${color.reset} ${msg}`);
      }
    },
  });
  return oauthBundle;
}

// Serve temporary signed image links before OAuth catch-all routing.
app.get("/media/:token", (req, res) => {
  const token = req.params.token;
  const record = mediaTokens.resolve(token);
  if (!record) {
    res.status(404).type("text/plain").send("Image link not found or expired.");
    return;
  }
  res.setHeader("Content-Type", record.mimeType);
  res.setHeader("Content-Length", String(record.bytes));
  res.setHeader("Cache-Control", "private, no-store");
  res.setHeader("X-Content-Type-Options", "nosniff");
  const stream = fs.createReadStream(record.realPath);
  stream.on("error", () => {
    if (!res.headersSent) {
      res.status(404).type("text/plain").send("Image file no longer available.");
    } else {
      res.end();
    }
  });
  stream.pipe(res);
});

if (AUTH_MODE === "oauth") {
  if (PUBLIC_ORIGIN) {
    initializeOAuth(PUBLIC_ORIGIN);
  } else if (!TAILSCALE_FUNNEL) {
    initializeOAuth(`http://127.0.0.1:${PORT}`);
  }

  // Delegate OAuth endpoints (/.well-known/*, /register, /authorize, /token, /revoke, /oauth/consent)
  // dynamically so Tailscale Funnel can supply publicOrigin right after startup.
  app.use((req, res, next) => {
    if (req.path === MCP_PATH) {
      next();
      return;
    }
    if (!oauthBundle) {
      res.status(503).json({
        error: "temporarily_unavailable",
        error_description: "OAuth server is waiting for Tailscale Funnel public origin.",
      });
      return;
    }
    oauthBundle.authRouter(req, res, next);
  });
}

const requireOAuthIfEnabled: express.RequestHandler = (req, res, next) => {
  if (AUTH_MODE !== "oauth") {
    next();
    return;
  }
  if (!oauthBundle) {
    res.status(503).json({
      jsonrpc: "2.0",
      error: {
        code: -32000,
        message: "Server is waiting for Tailscale Funnel public origin.",
      },
      id: null,
    });
    return;
  }
  oauthBundle.bearerAuthMiddleware(req, res, next);
};

app.use(MCP_PATH, mcpCors, requireOAuthIfEnabled);

app.post(MCP_PATH, async (req, res) => {
  const method = (req.body as { method?: string } | undefined)?.method;
  if (method && method !== "tools/call") {
    console.log(
      `${color.dim}[${ts()}]${color.reset} ${color.yellow}• MCP ${method}${color.reset}`
    );
  }

  const server = createMcpServer();
  const transport = new StreamableHTTPServerTransport({
    sessionIdGenerator: undefined,
    enableJsonResponse: true,
  });

  res.on("close", () => {
    transport.close();
    server.close();
  });

  try {
    await server.connect(transport);
    await transport.handleRequest(req, res, req.body);
  } catch (err) {
    console.error(`[${ts()}] MCP error:`, err);
    if (!res.headersSent) {
      res.status(500).json({
        jsonrpc: "2.0",
        error: { code: -32603, message: "Internal server error" },
        id: null,
      });
    }
  }
});

const methodNotAllowed: express.RequestHandler = (_req, res) => {
  res.status(405).json({
    jsonrpc: "2.0",
    error: { code: -32000, message: "Method not allowed." },
    id: null,
  });
};

app.get(MCP_PATH, methodNotAllowed);
app.delete(MCP_PATH, methodNotAllowed);

let funnel: TailscaleFunnelHandle | null = null;
let shuttingDown = false;

const httpServer = app.listen(PORT, "127.0.0.1", () => {
  console.log(`Workspace : ${WORKSPACE_DIR}`);
  if (AUTH_MODE === "oauth") {
    const consentMode = OAUTH_PASSWORD ? "OAUTH_PASSWORD" : "Terminal OTP";
    console.log(`Auth mode : oauth (${consentMode})`);
    console.log(`OAuth DB  : ${OAUTH_STATE_FILE}`);
    console.log(
      `OAuth TTL : access=${OAUTH_ACCESS_TOKEN_TTL_SEC}s (+${OAUTH_ACCESS_TOKEN_GRACE_SEC}s grace), refresh=${OAUTH_REFRESH_TOKEN_TTL_SEC}s`
    );
  } else {
    console.log(`Auth mode : secret (URL path token)`);
  }
  console.log(`Local URL : http://127.0.0.1:${PORT}${MCP_PATH}`);
  if (PUBLIC_ORIGIN) {
    console.log(`Public URL: ${PUBLIC_ORIGIN}${MCP_PATH}`);
  }

  if (!TAILSCALE_FUNNEL) {
    console.log(
      `${color.dim}[${ts()}] • Tailscale Funnel disabled (TAILSCALE_FUNNEL=0)${color.reset}`
    );
    return;
  }

  console.log(
    `${color.dim}[${ts()}]${color.reset} ${color.yellow}• Binding Tailscale Funnel (https:${TAILSCALE_HTTPS_PORT} -> 127.0.0.1:${PORT})...${color.reset}`
  );

  funnel = startTailscaleFunnel({
    port: PORT,
    httpsPort: TAILSCALE_HTTPS_PORT,
    onReady: (publicOrigin) => {
      if (!activePublicOrigin) {
        activePublicOrigin = publicOrigin.replace(/\/+$/, "");
      }
      if (AUTH_MODE === "oauth" && !oauthBundle) {
        initializeOAuth(publicOrigin);
      }
      console.log(
        `${color.dim}[${ts()}]${color.reset} ${color.green}✓ Tailscale Funnel ready${color.reset}`
      );
      if (!PUBLIC_ORIGIN) {
        console.log(`Public URL: ${publicOrigin}${MCP_PATH}`);
      }
    },
    onLog: (line) => {
      console.log(`${color.dim}[tailscale] ${line}${color.reset}`);
    },
    onError: (line) => {
      console.error(`${color.red}[tailscale] ${line}${color.reset}`);
    },
    onExit: (code, signal) => {
      if (shuttingDown) return;
      const cleanExit =
        code === 0 || signal === "SIGINT" || signal === "SIGTERM";
      if (!cleanExit) {
        console.error(
          `${color.dim}[${ts()}]${color.reset} ${color.red}✗ Tailscale Funnel exited unexpectedly (code=${code}, signal=${signal})${color.reset}`
        );
      }
      void shutdown("tailscale-exit", cleanExit ? 0 : (code ?? 1));
    },
  });
});
httpServer.keepAliveTimeout = 95_000;
httpServer.headersTimeout = 100_000;

async function shutdown(reason: string, exitCode = 0): Promise<void> {
  if (shuttingDown) return;
  shuttingDown = true;

  console.log(
    `\n${color.dim}[${ts()}]${color.reset} ${color.yellow}• Shutting down (${reason})...${color.reset}`
  );

  const forceExit = setTimeout(() => {
    process.exit(exitCode);
  }, 4000);
  forceExit.unref();

  if (funnel) {
    await funnel.stop();
    funnel = null;
  }

  httpServer.closeAllConnections?.();
  httpServer.close(() => {
    clearTimeout(forceExit);
    process.exit(exitCode);
  });
}

process.on("SIGINT", () => {
  void shutdown("SIGINT", 0);
});

process.on("SIGTERM", () => {
  void shutdown("SIGTERM", 0);
});
