/*
 * Logging — lifecycle logs (log/warn/die) go to stderr; per-request lines
 * (reqLog) go to a size-rotated file by default, `-` for stderr, or off.
 */
import fs from "node:fs";
import path from "node:path";

/* ------------------------------------------------------------------ */
/* Logging                                                             */
/* ------------------------------------------------------------------ */

let verbose = true;

export function setVerbose(v: boolean): void {
  verbose = v;
}

export function log(...a: unknown[]): void {
  if (!verbose) {
    return;
  }
  process.stderr.write(`[mocknet] ${new Date().toISOString()} ${a.join(" ")}\n`);
}
export function warn(...a: unknown[]): void {
  process.stderr.write(`[mocknet] WARNING: ${a.join(" ")}\n`);
}
export function die(msg: string): never {
  process.stderr.write(`mocknet: error: ${msg}\n`);
  process.exit(1);
}

/* Per-request ("query") log: goes to a file with size-based rotation, NOT to
 * the terminal — the terminal keeps only config/lifecycle logs (startup, rule
 * listing, reloads, listening ports, warnings). `--log-file -` sends it to
 * stderr instead (legacy all-on-terminal behavior); `off` disables it. */
export const DEFAULT_MAX_LOG_BYTES = 10 * 1024 * 1024; // 10 MiB
let REQ_LOG_FILE: string | null = null; // null = disabled, '-' = stderr
let REQ_LOG_MAX = DEFAULT_MAX_LOG_BYTES;
let reqLogDirReady = false;
let reqLogLastSizeCheck = 0;

export function configureRequestLog(file: string | null, maxBytes?: number): void {
  REQ_LOG_FILE = file;
  if (maxBytes !== undefined) {
    REQ_LOG_MAX = Math.max(1, Math.floor(maxBytes));
  }
}

export function reqLog(...a: unknown[]): void {
  const line = `[mocknet] ${new Date().toISOString()} ${a.join(" ")}\n`;
  if (REQ_LOG_FILE === "-") {
    if (verbose) {
      process.stderr.write(line);
    }
    return;
  }
  if (!REQ_LOG_FILE) {
    return;
  }
  try {
    if (!reqLogDirReady) {
      fs.mkdirSync(path.dirname(REQ_LOG_FILE), { recursive: true });
      reqLogDirReady = true;
    }
  } catch {
    /* fall through to the append attempt */
  }
  const now = Date.now();
  if (now - reqLogLastSizeCheck >= 250) {
    // don't stat() on every single request
    reqLogLastSizeCheck = now;
    try {
      if (fs.statSync(REQ_LOG_FILE).size >= REQ_LOG_MAX) {
        const bak = REQ_LOG_FILE + ".1"; // keep one previous generation
        try {
          fs.unlinkSync(bak);
        } catch {
          /* no previous backup */
        }
        fs.renameSync(REQ_LOG_FILE, bak);
        log(`request log ${REQ_LOG_FILE} reached ${fmtSize(REQ_LOG_MAX)}, rotated to ${bak}`);
      }
    } catch {
      /* no log file yet */
    }
  }
  try {
    fs.appendFileSync(REQ_LOG_FILE, line);
  } catch {
    /* logging must never break the proxy */
  }
}

export function parseLogSize(s: string): number {
  const m = /^(\d+(?:\.\d+)?)\s*(b|kb?|mb?|gb?)?$/i.exec(s.trim());
  if (!m) {
    die(`invalid size "${s}" (examples: 1048576, 512K, 10M, 1G)`);
  }
  const mult: Record<string, number> = {
    b: 1,
    g: 1024 ** 3,
    gb: 1024 ** 3,
    k: 1024,
    kb: 1024,
    m: 1024 ** 2,
    mb: 1024 ** 2,
  };
  return Math.max(1, Math.floor(parseFloat(m[1]!) * (mult[(m[2] ?? "b").toLowerCase()] ?? 1)));
}
export function fmtSize(n: number): string {
  if (n >= 1024 ** 3 && n % 1024 ** 3 === 0) {
    return `${n / 1024 ** 3} GiB`;
  }
  if (n >= 1024 ** 2 && n % 1024 ** 2 === 0) {
    return `${n / 1024 ** 2} MiB`;
  }
  if (n >= 1024 && n % 1024 === 0) {
    return `${n / 1024} KiB`;
  }
  return `${n} B`;
}
