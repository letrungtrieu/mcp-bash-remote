import { execFile } from "node:child_process";
import crypto from "node:crypto";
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

const execFileAsync = promisify(execFile);

const PORT = Number(process.env.PORT ?? 8767);
const WORKSPACE_DIR = path.resolve(process.env.WORKSPACE_DIR ?? process.cwd());
const MCP_SECRET =
  process.env.MCP_SECRET ?? crypto.randomBytes(24).toString("hex");
const CMD_TIMEOUT_MS = Number(process.env.CMD_TIMEOUT_MS ?? 15_000);
const LOG_OUTPUT = process.env.LOG_OUTPUT === "1";
const TAILSCALE_FUNNEL =
  process.env.TAILSCALE_FUNNEL !== "0" &&
  process.env.TAILSCALE_FUNNEL !== "false";
const TAILSCALE_HTTPS_PORT = Number(process.env.TAILSCALE_HTTPS_PORT ?? 443);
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
  const server = new McpServer({
    name: "mcp-bash-remote",
    version: "1.0.0",
  });

  server.tool(
    "bash",
    `Run a bash command inside the local project workspace (${WORKSPACE_DIR}). Use this to inspect files, search with rg/grep, or check git status.`,
    {
      command: z.string().min(1).describe("The bash command to execute"),
      subdir: z
        .string()
        .optional()
        .describe("Optional relative subdirectory inside the workspace"),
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

  return server;
}

const app = express();
app.use(express.json({ limit: "1mb" }));

const MCP_PATH = `/mcp/${MCP_SECRET}`;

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
  console.log(`Local URL : http://127.0.0.1:${PORT}${MCP_PATH}`);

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
      console.log(
        `${color.dim}[${ts()}]${color.reset} ${color.green}✓ Tailscale Funnel ready${color.reset}`
      );
      console.log(`Public URL: ${publicOrigin}${MCP_PATH}`);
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
