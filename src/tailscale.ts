import { spawn, type ChildProcess } from "node:child_process";

export interface TailscaleFunnelOptions {
  port: number;
  httpsPort?: number;
  onReady?: (publicOrigin: string) => void;
  onLog?: (line: string) => void;
  onError?: (line: string) => void;
  onExit?: (code: number | null, signal: NodeJS.Signals | null) => void;
}

export interface TailscaleFunnelHandle {
  stop: () => Promise<void>;
}

const TS_ORIGIN_RE = /https:\/\/[a-zA-Z0-9.-]+\.ts\.net(?::\d+)?/;

export function startTailscaleFunnel(
  options: TailscaleFunnelOptions
): TailscaleFunnelHandle {
  const httpsPort = options.httpsPort ?? 443;
  const args = [
    "funnel",
    "--yes",
    `--https=${httpsPort}`,
    `http://127.0.0.1:${options.port}`,
  ];

  const child: ChildProcess = spawn("tailscale", args, {
    stdio: ["ignore", "pipe", "pipe"],
  });

  let readyNotified = false;
  let stopping = false;
  let exited = false;

  const notifyExit = (code: number | null, signal: NodeJS.Signals | null) => {
    if (exited) return;
    exited = true;
    if (!stopping) {
      options.onExit?.(code, signal);
    }
  };

  const handleChunk = (chunk: Buffer, isError: boolean) => {
    const lines = chunk
      .toString("utf8")
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean);

    for (const line of lines) {
      if (!readyNotified) {
        const match = line.match(TS_ORIGIN_RE);
        if (match) {
          readyNotified = true;
          options.onReady?.(match[0]);
        }
      }

      if (isError) {
        options.onError?.(line);
      } else {
        options.onLog?.(line);
      }
    }
  };

  child.stdout?.on("data", (chunk: Buffer) => handleChunk(chunk, false));
  child.stderr?.on("data", (chunk: Buffer) => handleChunk(chunk, true));

  child.on("error", (err) => {
    options.onError?.(`Failed to start tailscale: ${err.message}`);
    notifyExit(1, null);
  });

  child.on("exit", (code, signal) => {
    notifyExit(code, signal);
  });

  const stop = (): Promise<void> =>
    new Promise((resolve) => {
      stopping = true;

      if (exited || child.exitCode !== null || child.signalCode !== null) {
        resolve();
        return;
      }

      const timer = setTimeout(() => {
        child.kill("SIGKILL");
        resolve();
      }, 3000);

      child.once("exit", () => {
        clearTimeout(timer);
        resolve();
      });

      child.kill("SIGINT");
    });

  return { stop };
}
