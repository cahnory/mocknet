// Shared helpers for the node:test e2e suites (test/*.test.ts).
import { spawn } from "node:child_process";
import type { ChildProcess } from "node:child_process";
import type { RequestOptions } from "node:http";
import type http from "node:http";
import type https from "node:https";
import net from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const srcIndex = path.join(root, "src", "index.ts");

export interface Resp {
  body: string;
  status: number | undefined;
}

export interface ProxyHandle {
  child: ChildProcess;
  err: () => string;
  out: () => string;
}

interface CliResult {
  code: number | null;
  out: string;
}

// Strip the sandbox HTTP proxy env (NODE_USE_ENV_PROXY routes raw
// http.request through a filtering proxy that blocks non-allowlisted hosts).
function cleanEnv(): NodeJS.ProcessEnv {
  const env = { ...process.env };
  for (const k of Object.keys(env)) {
    if (/proxy/i.test(k)) {
      delete env[k];
    }
  }
  return env;
}

export const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

export function reqP(
  mod: typeof http | typeof https,
  opts: RequestOptions,
  body: string | null = null,
  ca?: string,
): Promise<Resp> {
  return new Promise((resolve, reject) => {
    const o: RequestOptions = ca
      ? ({ ...opts, ca, rejectUnauthorized: true } as RequestOptions)
      : opts;
    const r = mod.request(o, (res) => {
      let d = "";
      res.on("data", (c: Buffer) => (d += c.toString()));
      res.on("error", reject);
      res.on("end", () => resolve({ body: d, status: res.statusCode }));
      res.on("aborted", () => reject(new Error("aborted")));
    });
    r.on("error", reject);
    if (body) {
      r.write(body);
    }
    r.end();
  });
}

export const freePort = (): Promise<number> =>
  new Promise((resolve, reject) => {
    const s = net.createServer();
    s.once("error", reject);
    s.listen(0, "127.0.0.1", () => {
      const a = s.address();
      const p = typeof a === "object" && a ? a.port : 0;
      s.close(() => resolve(p));
    });
  });

export const listen = (s: net.Server, port: number, host: string): Promise<void> =>
  new Promise((resolve, reject) => {
    s.once("error", reject);
    s.listen(port, host, () => {
      s.off("error", reject);
      resolve();
    });
  });

type CloseableServer = net.Server & { closeAllConnections?: () => void };

export async function closeServer(s: CloseableServer): Promise<void> {
  s.closeAllConnections?.();
  await new Promise<void>((resolve) => s.close(() => resolve()));
}

export function startProxy(args: string[]): ProxyHandle {
  const child = spawn("node", [srcIndex, ...args], {
    env: cleanEnv(),
    stdio: ["pipe", "pipe", "pipe"],
  });
  let out = "";
  let err = "";
  child.stdout!.on("data", (d: Buffer) => {
    out += d.toString();
  });
  child.stderr!.on("data", (d: Buffer) => {
    err += d.toString();
    if (process.env.FP_DEBUG) {
      process.stderr.write("[P] " + d);
    }
  });
  return { child, err: () => err, out: () => out };
}

// Wait until the proxy's captured output matches `re`; fails on timeout or
// if the proxy process exits early.
export async function waitForOutput(p: ProxyHandle, re: RegExp, timeoutMs = 15000): Promise<void> {
  const start = Date.now();
  for (;;) {
    const all = p.out() + p.err();
    if (re.test(all)) {
      return;
    }
    if (p.child.exitCode !== null || p.child.signalCode !== null) {
      throw new Error(`proxy exited early (${p.child.exitCode ?? p.child.signalCode}): ${all}`);
    }
    if (Date.now() - start > timeoutMs) {
      throw new Error(`timeout waiting for ${re}; output so far: ${all}`);
    }
    await sleep(50);
  }
}

export async function stopProxy(p: ProxyHandle, sig: NodeJS.Signals = "SIGTERM"): Promise<void> {
  if (p.child.exitCode !== null || p.child.signalCode !== null) {
    return;
  }
  const exited = new Promise<void>((resolve) => p.child.once("exit", () => resolve()));
  p.child.kill(sig);
  await Promise.race([exited, sleep(3000)]);
  if (p.child.exitCode === null && p.child.signalCode === null) {
    p.child.kill("SIGKILL");
  }
  await exited;
}

export function runCli(args: string[]): Promise<CliResult> {
  return new Promise((resolve) => {
    const p = spawn("node", [srcIndex, ...args], { env: cleanEnv(), stdio: "pipe" });
    let out = "";
    p.stdout!.on("data", (d: Buffer) => (out += d.toString()));
    p.stderr!.on("data", (d: Buffer) => (out += d.toString()));
    p.on("exit", (code) => resolve({ code, out }));
  });
}
