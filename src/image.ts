import crypto from "node:crypto";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";

export type SupportedImageMime =
  | "image/png"
  | "image/jpeg"
  | "image/webp"
  | "image/gif";

const MIME_EXT: Record<SupportedImageMime, string> = {
  "image/png": ".png",
  "image/jpeg": ".jpg",
  "image/webp": ".webp",
  "image/gif": ".gif",
};

export interface ImageToolConfig {
  workspaceDir: string;
  extraAllowedDirs: string[];
  maxBytes: number;
  defaultTtlSec: number;
}

export interface PreparedImage {
  realPath: string;
  mimeType: SupportedImageMime;
  ext: string;
  bytes: number;
  width?: number;
  height?: number;
}

export interface MediaTokenRecord {
  realPath: string;
  mimeType: SupportedImageMime;
  bytes: number;
  expiresAt: number;
}

const MAX_ACTIVE_TOKENS = 200;

export class MediaTokenStore {
  private readonly records = new Map<string, MediaTokenRecord>();

  private purgeExpired(now: number): void {
    for (const [token, rec] of this.records) {
      if (rec.expiresAt <= now) {
        this.records.delete(token);
      }
    }
  }

  create(image: PreparedImage, ttlSec: number): { token: string; expiresAt: number } {
    const now = Date.now();
    this.purgeExpired(now);

    // Evict oldest tokens if store reaches cap to keep memory bounded.
    while (this.records.size >= MAX_ACTIVE_TOKENS) {
      const oldestKey = this.records.keys().next().value;
      if (!oldestKey) break;
      this.records.delete(oldestKey);
    }

    const token = `${crypto.randomBytes(24).toString("base64url")}${image.ext}`;
    const expiresAt = now + ttlSec * 1000;
    this.records.set(token, {
      realPath: image.realPath,
      mimeType: image.mimeType,
      bytes: image.bytes,
      expiresAt,
    });
    return { token, expiresAt };
  }

  resolve(token: string): MediaTokenRecord | null {
    const rec = this.records.get(token);
    if (!rec) return null;
    if (rec.expiresAt <= Date.now()) {
      this.records.delete(token);
      return null;
    }
    return rec;
  }
}

function expandHome(rawPath: string): string {
  return rawPath.replace(/^~(?=$|\/)/, os.homedir());
}

export async function buildAllowedImageRoots(
  workspaceDir: string,
  extraAllowedDirs: string[]
): Promise<string[]> {
  // Always allow workspaceDir and /tmp (plus os.tmpdir() if distinct) by default.
  const candidates = [workspaceDir, "/tmp", os.tmpdir(), ...extraAllowedDirs].map(
    (dir) => path.resolve(expandHome(dir))
  );

  const unique = new Set<string>();
  for (const dir of candidates) {
    try {
      unique.add(await fs.realpath(dir));
    } catch {
      unique.add(dir);
    }
  }
  return [...unique];
}

function isInsideRoot(targetRealPath: string, rootRealPath: string): boolean {
  const rel = path.relative(rootRealPath, targetRealPath);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

export async function resolveSafeImagePath(
  inputPath: string,
  workspaceDir: string,
  extraAllowedDirs: string[]
): Promise<string> {
  const expanded = expandHome(inputPath.trim());
  if (!expanded) {
    throw new Error("Image path must not be empty");
  }
  const resolved = path.isAbsolute(expanded)
    ? path.resolve(expanded)
    : path.resolve(workspaceDir, expanded);

  let realTarget: string;
  try {
    realTarget = await fs.realpath(resolved);
  } catch {
    throw new Error(`Image file not found: ${inputPath}`);
  }

  const stat = await fs.stat(realTarget);
  if (!stat.isFile()) {
    throw new Error(`Path is not a regular file: ${inputPath}`);
  }

  const allowedRoots = await buildAllowedImageRoots(workspaceDir, extraAllowedDirs);
  if (!allowedRoots.some((root) => isInsideRoot(realTarget, root))) {
    throw new Error(
      `Image path must stay inside WORKSPACE_DIR or /tmp (allowed: ${allowedRoots.join(", ")})`
    );
  }
  return realTarget;
}

export function detectImageMime(buf: Buffer): SupportedImageMime | null {
  if (
    buf.length >= 8 &&
    buf[0] === 0x89 &&
    buf[1] === 0x50 &&
    buf[2] === 0x4e &&
    buf[3] === 0x47 &&
    buf[4] === 0x0d &&
    buf[5] === 0x0a &&
    buf[6] === 0x1a &&
    buf[7] === 0x0a
  ) {
    return "image/png";
  }
  if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    return "image/jpeg";
  }
  if (
    buf.length >= 12 &&
    buf.subarray(0, 4).toString("ascii") === "RIFF" &&
    buf.subarray(8, 12).toString("ascii") === "WEBP"
  ) {
    return "image/webp";
  }
  if (buf.length >= 6) {
    const sig = buf.subarray(0, 6).toString("ascii");
    if (sig === "GIF87a" || sig === "GIF89a") {
      return "image/gif";
    }
  }
  return null;
}

function readPngDimensions(buf: Buffer): { width: number; height: number } | null {
  if (buf.length < 24) return null;
  return { width: buf.readUInt32BE(16), height: buf.readUInt32BE(20) };
}

export async function prepareLocalImage(
  inputPath: string,
  config: ImageToolConfig
): Promise<PreparedImage> {
  const realPath = await resolveSafeImagePath(
    inputPath,
    config.workspaceDir,
    config.extraAllowedDirs
  );

  const stat = await fs.stat(realPath);
  if (stat.size > config.maxBytes) {
    throw new Error(
      `Image exceeds max size (${stat.size} bytes > ${config.maxBytes} bytes): ${inputPath}`
    );
  }

  // Read only the header bytes needed to verify magic signature and PNG dimensions.
  const fh = await fs.open(realPath, "r");
  const header = Buffer.alloc(Math.min(32, stat.size));
  try {
    await fh.read(header, 0, header.length, 0);
  } finally {
    await fh.close();
  }

  const mimeType = detectImageMime(header);
  if (!mimeType) {
    throw new Error(
      `Unsupported image format (expected PNG, JPEG, WebP, or GIF): ${inputPath}`
    );
  }

  const pngDims = mimeType === "image/png" ? readPngDimensions(header) : null;
  return {
    realPath,
    mimeType,
    ext: MIME_EXT[mimeType],
    bytes: stat.size,
    width: pngDims?.width,
    height: pngDims?.height,
  };
}
