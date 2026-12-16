/*
 * Proxy core — HTTP server + TLS (MITM) server, rule dispatch, actions
 * (respond / fail / passthrough with latency, jitter, drop rate, throttle),
 * host rewrite, and CONNECT handling for explicit-proxy mode.
 */
import http from "node:http";
import type { IncomingMessage, ServerResponse } from "node:http";
import https from "node:https";
import type { AddressInfo } from "node:net";
import { Readable } from "node:stream";
import type { Duplex } from "node:stream";
import tls from "node:tls";
import type { SecureContext, TLSSocket } from "node:tls";
import zlib from "node:zlib";

import { CertAuthority } from "./cert.ts";
import type { Config, ModifyAction, PassthroughAction, StepAction } from "./config.ts";
import { Resolver } from "./dns.ts";
import { log, reqLog, warn } from "./log.ts";
import { matchRule } from "./match.ts";
import type { Edit } from "./modify.ts";
import { patchBody } from "./modify.ts";

/* ------------------------------------------------------------------ */
/* Proxy core                                                          */
/* ------------------------------------------------------------------ */

const HOP_HEADERS = [
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "proxy-connection",
];

// Classical groups only: this is a localhost test proxy, and post-quantum
// groups (X25519MLKEM768 / X25519Kyber768Draft00 in OpenSSL 3.5+) cause
// decode_error (alert 50) with some clients (BoringSSL builds, older
// Electron), surfacing as ERR_SSL_PROTOCOL_ERROR.
const GROUPS = "X25519:prime256v1:secp384r1";

// Bodies larger than this are never buffered for "modify" (they stream through
// untouched), so a rule cannot make the proxy swallow a huge download.
const MAX_MODIFY_BYTES = 10 * 1024 * 1024; // 10 MiB

// Cap for values/snippets printed by the opt-in per-rule "log" lines.
const LOG_CLIP = 200;
const LOG_MAX_CHANGES = 10;

function clip(s: string, n = LOG_CLIP): string {
  return s.length > n ? s.slice(0, n) + `...(${s.length} chars)` : s;
}
function clipJson(v: unknown): string {
  try {
    return clip(JSON.stringify(v) ?? "undefined");
  } catch {
    return String(v);
  }
}

interface ProxyOpts {
  caDir: string;
  hijack: boolean;
  hostsFile: string;
  ports: [number, number | null];
  strictUpstreamTls?: boolean | undefined;
}

export class MockNet {
  cfg: Config;
  opts: ProxyOpts; // { caDir, hostsFile, hijack, ports, strictUpstreamTls }
  ca: CertAuthority;
  resolver: Resolver;
  defaultCtx: SecureContext;
  httpsHandler: http.Server;
  httpsProxy: tls.Server;
  httpServer: http.Server;
  cleanupDone = false;

  constructor(cfg: Config, opts: ProxyOpts) {
    this.cfg = cfg;
    this.opts = opts;
    this.ca = new CertAuthority(opts.caDir);
    this.resolver = new Resolver(cfg.upstream);
    this.defaultCtx = tls.createSecureContext(this.ca.leaf("mocknet.internal"));
    this.httpsHandler = http.createServer((req, res) => {
      void this.handle(req, res, "https");
    });
    this.httpsHandler.on("clientError", () => {});
    this.httpsProxy = tls.createServer(
      {
        ecdhCurve: GROUPS,
        SNICallback: (name, cb) => {
          try {
            cb(null, this.ca.secureContext(name));
          } catch {
            cb(null, this.defaultCtx);
          }
        },
        ...this.defaultCtxToOptions(),
      },
      (socket: TLSSocket) => {
        socket.on("error", () => socket.destroy());
        this.httpsHandler.emit("connection", socket);
      },
    );
    // A plain-HTTP client (e.g. a browser told to use THIS port as its proxy)
    // sends CONNECT/plaintext here; the TLS handshake then fails and browsers
    // show a cryptic ERR_SSL_PROTOCOL_ERROR. Answer with a readable 400 and log it.
    this.httpsProxy.on("tlsClientError", (err: Error, socket: TLSSocket) => {
      if (/socket hang up|ECONNRESET|EPIPE/.test(err.message)) {
        socket.destroy();
        return;
      } // benign disconnect
      const alert = /alert number (\d+)/.exec(err.message);
      warn(
        `TLS handshake failed on the TLS port${alert ? ` — peer sent alert ${alert[1]}` : ""}: ` +
          `${err.message.split(":").slice(0, 4).join(":")} — if a proxy client (CONNECT) was sent here, it must use the HTTP port instead`,
      );
      try {
        socket.end(
          "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n" +
            "mocknet: this is the TLS (MITM) port. Send TLS here, or point proxy clients at the HTTP port (CONNECT).\r\n",
        );
      } catch {
        socket.destroy();
      }
    });
    this.httpServer = http.createServer((req, res) => {
      void this.handle(req, res, "http");
    });
    this.httpServer.on("connect", (req, socket, head) => this.handleConnect(req, socket, head));
    this.httpServer.on("clientError", () => {});
  }

  defaultCtxToOptions(): { cert: string; key: string } {
    const l = this.ca.leaf("mocknet.internal");
    return { cert: l.cert, key: l.key };
  }

  start(): Promise<void> {
    const httpPort = this.opts.ports[0];
    const httpsPort = this.opts.ports[1];
    return new Promise((resolve, reject) => {
      let pending = 2;
      const done = (e?: Error) => {
        if (e) {
          return reject(e);
        }
        if (--pending === 0) {
          resolve();
        }
      };
      this.httpServer.listen(httpPort === 443 ? 8080 : httpPort, "127.0.0.1", () => {
        const addr = this.httpServer.address() as AddressInfo | null;
        log(`HTTP  listening on 127.0.0.1:${addr ? addr.port : httpPort}`);
        done();
      });
      this.httpServer.on("error", done);
      if (httpsPort) {
        this.httpsProxy.listen(httpsPort, "127.0.0.1", () => {
          log(`HTTPS listening on :${httpsPort} (MITM, SNI-routed)`);
          done();
        });
        this.httpsProxy.on("error", done);
      } else {
        pending--;
      }
    });
  }

  /* --- request handling ------------------------------------------- */

  async handle(req: IncomingMessage, res: ServerResponse, proto: string): Promise<void> {
    let host = req.headers.host || "";
    let urlPath = req.url || "/";
    if (/^https?:\/\//i.test(urlPath)) {
      // explicit proxy, absolute-form
      const u = new URL(urlPath);
      proto = u.protocol.replace(":", "");
      host = u.host;
      urlPath = u.pathname + u.search;
    }
    const fullUrl = `${proto}://${host}${urlPath}`;
    const method = req.method ?? "GET";
    const m = matchRule(this.cfg, method, fullUrl);
    if (!m) {
      reqLog(`-- no match  ${method} ${fullUrl}`);
      return this.passthrough(req, res, proto, host, urlPath, {});
    }
    const r = m.rule;
    reqLog(`-> MATCH ${r.name} ${method} ${fullUrl}`);
    let action: StepAction;
    if (r.action.type === "sequence") {
      const steps = r.action.steps;
      const i = r.seq % steps.length;
      r.seq++;
      action = steps[i]!;
      reqLog(`   sequence step ${i + 1}/${steps.length}: ${action.type}`);
    } else {
      action = r.action;
    }
    this.execute(req, res, action, proto, host, urlPath, r.log);
  }

  execute(
    req: IncomingMessage,
    res: ServerResponse,
    action: StepAction,
    proto: string,
    host: string,
    urlPath: string,
    ruleLog = false,
  ): void {
    switch (action.type) {
      case "respond": {
        const headers: Record<string, string> = { ...action.headers };
        const body = action.body === undefined ? "" : action.body;
        if (headers["content-type"] === undefined && body && !headers["Content-Type"]) {
          headers["content-type"] = "text/plain; charset=utf-8";
        }
        if (action.retry_after !== null && action.retry_after !== undefined) {
          headers["retry-after"] = String(action.retry_after);
        }
        // consume the request body so clients that pipeline don't hang
        req.resume();
        res.writeHead(action.status, headers);
        res.end(body);
        reqLog(`   responded ${action.status} (${body.length} bytes)`);
        return;
      }
      case "fail": {
        const sock = res.socket!;
        req.resume();
        switch (action.mode) {
          case "connection_refused":
          case "dns_failure":
            reqLog(`   failing: ${action.mode}`);
            sock.destroy();
            return;
          case "connection_reset":
            reqLog("   failing: connection_reset");
            setTimeout(() => {
              try {
                sock.destroy();
              } catch {}
            }, 10);
            return;
          case "timeout": {
            const ms = action.timeout_ms === null ? 30000 : action.timeout_ms;
            reqLog(`   failing: timeout (destroying socket in ${ms}ms)`);
            if (res.setTimeout) {
              res.setTimeout(0);
            }
            sock.setTimeout(ms, () => {
              reqLog(`   timeout elapsed (${ms}ms), destroying`);
              sock.destroy();
            });
            return;
          }
        }
        return;
      }
      case "passthrough":
      case "modify": {
        let delay = action.latency_ms || 0;
        if (action.jitter_ms) {
          delay += Math.floor(Math.random() * action.jitter_ms);
        }
        if (action.drop_rate && Math.random() < action.drop_rate) {
          reqLog(`   ${action.type}: random drop (rate ${action.drop_rate})`);
          req.resume();
          res.socket?.destroy();
          return;
        }
        if (delay) {
          reqLog(`   ${action.type}: delaying ${delay}ms`);
          const t = setTimeout(() => {
            void this.passthrough(req, res, proto, host, urlPath, action, ruleLog);
          }, delay);
          req.on("error", () => clearTimeout(t));
          res.on("error", () => clearTimeout(t));
          return;
        }
        void this.passthrough(req, res, proto, host, urlPath, action, ruleLog);
        return;
      }
    }
  }

  async passthrough(
    req: IncomingMessage,
    res: ServerResponse,
    proto: string,
    hostHeader: string,
    urlPath: string,
    action: Partial<Omit<PassthroughAction, "type">> & Partial<Pick<ModifyAction, "edits">>,
    ruleLog = false,
  ): Promise<void> {
    const hostname = (hostHeader.split(":")[0] ?? "").toLowerCase();
    let port = Number(hostHeader.split(":")[1]) || (proto === "https" ? 443 : 80);
    // "rewrite": forward to the target host instead — SNI + Host header are
    // rewritten, the path is preserved. Rules were matched against the
    // ORIGINAL url, so rule scoping by original host is unaffected.
    let serverName = hostname;
    let upstreamHostHeader = hostHeader;
    const target = this.cfg.rewrite[hostname];
    if (target) {
      const tm = /^([^:]+)(?::(\d+))?$/.exec(target);
      const targetHost = (tm?.[1] ?? target).toLowerCase();
      if (tm?.[2]) {
        port = Number(tm[2]);
        upstreamHostHeader = target;
      } else if (hostHeader.includes(":")) {
        upstreamHostHeader = `${targetHost}:${port}`;
      } else {
        upstreamHostHeader = targetHost;
      }
      serverName = targetHost;
      reqLog(`   rewrite ${hostname} -> ${upstreamHostHeader}`);
    }
    // upstream pins are keyed by the TARGET host (i.e. after the rewrite)
    let ip = await this.resolver.lookup(serverName);
    if (ip) {
      // a pin may carry its own port, e.g. "127.0.0.1:9000"
      const pm = /^([^:]+):(\d+)$/.exec(ip);
      if (pm) {
        ip = pm[1]!;
        port = Number(pm[2]);
      }
    }
    if (!ip) {
      warn(
        `passthrough to ${serverName}${serverName !== hostname ? ` (rewritten from ${hostname})` : ""}: no IP known, failing connection`,
      );
      res.socket?.destroy();
      return;
    }
    const headers = { ...req.headers };
    headers.host = upstreamHostHeader;
    if (headers["proxy-connection"]) {
      delete headers["proxy-connection"];
    }
    const mod = proto === "https" ? https : http;
    const opts: https.RequestOptions = {
      headers,
      host: ip,
      method: req.method,
      path: urlPath,
      port,
      rejectUnauthorized: !!this.opts.strictUpstreamTls,
      servername: serverName,
    };
    if (action.edits && ruleLog) {
      reqLog(
        `   modify[log]: request accept-encoding: ${req.headers["accept-encoding"] ?? "(none)"}`,
      );
    }
    const upstream = mod.request(opts, (ures) => {
      const h = { ...ures.headers };
      for (const k of Object.keys(h)) {
        if (HOP_HEADERS.includes(k)) {
          delete h[k];
        }
      }
      // "modify": buffer the response and patch its JSON body instead of piping
      const cl = Number(h["content-length"] ?? NaN);
      const noBody = req.method === "HEAD" || ures.statusCode === 204 || ures.statusCode === 304;
      if (action.edits && !noBody && (Number.isNaN(cl) || cl <= MAX_MODIFY_BYTES)) {
        this.respondModified(res, ures, h, action.edits, action.bandwidth_kbps ?? null, ruleLog);
        return;
      }
      if (action.edits && ruleLog) {
        const why = noBody
          ? `status ${ures.statusCode ?? "?"}/${req.method} (no body)`
          : `content-length ${Number.isNaN(cl) ? "chunked" : cl} exceeds ${MAX_MODIFY_BYTES}`;
        reqLog(`   modify[log]: response not buffered (${why}), streamed unchanged`);
      }
      res.writeHead(ures.statusCode ?? 502, h);
      if (action.bandwidth_kbps) {
        this.throttle(ures, res, action.bandwidth_kbps);
      } else {
        ures.pipe(res);
      }
      ures.on("error", () => {
        try {
          res.destroy();
        } catch {}
      });
    });
    upstream.on("error", (e) => {
      warn(`upstream error for ${hostname}: ${e.message}`);
      if (!res.headersSent) {
        res.writeHead(502, { "content-type": "text/plain" });
      }
      res.end(`mocknet: upstream error: ${e.message}`);
    });
    req.pipe(upstream);
  }

  // Buffer the upstream response, patch its JSON body with `edits`, and send
  // the result (identity-encoded, content-length fixed up). Non-JSON bodies and
  // responses over MAX_MODIFY_BYTES are forwarded untouched. When `verbose`
  // (rule-level "log": true), extra detail lines describe the upstream encoding
  // and the exact before -> after diff applied to the body.
  respondModified(
    res: ServerResponse,
    ures: IncomingMessage,
    headers: Record<string, string | string[] | undefined>,
    edits: Edit[],
    kbps: number | null,
    verbose = false,
  ): void {
    const chunks: Buffer[] = [];
    ures.on("data", (c: Buffer) => chunks.push(c));
    ures.on("error", () => {
      try {
        res.destroy();
      } catch {}
    });
    ures.on("end", () => {
      let buf = Buffer.concat(chunks);
      const enc = String(headers["content-encoding"] ?? "").toLowerCase();
      let decoded = false;
      let decodeErr: unknown = null;
      try {
        if (enc === "gzip" || enc === "x-gzip") {
          buf = zlib.gunzipSync(buf);
          decoded = true;
        } else if (enc === "deflate") {
          buf = zlib.inflateSync(buf);
          decoded = true;
        } else if (enc === "br") {
          buf = zlib.brotliDecompressSync(buf);
          decoded = true;
        } else if (enc === "zstd") {
          // Chromium's net stack advertises zstd and Cloudflare answers with
          // it; without this the JSONPath patch silently sees compressed bytes.
          buf = zlib.zstdDecompressSync(buf);
          decoded = true;
        }
      } catch (e) {
        decodeErr = e; // undecodable: forward the raw bytes unchanged
      }
      if (verbose) {
        reqLog(
          `   modify[log]: upstream ${ures.statusCode ?? "?"} content-encoding=${enc || "identity"} ` +
            `content-length=${headers["content-length"] ?? "chunked"} ` +
            `decoded=${enc ? decoded : "n/a"} body=${buf.length}B`,
        );
      }
      const patched = decoded || !enc ? patchBody(buf.toString("utf8"), edits) : null;
      if (!patched) {
        reqLog("   modify: body is not JSON (or undecodable), passed through unchanged");
        if (verbose) {
          reqLog(
            `   modify[log]: content-encoding="${enc || "identity"}" decoded=${decoded}` +
              (decodeErr
                ? ` (${(decodeErr as Error).message})`
                : enc
                  ? " (unsupported encoding)"
                  : "") +
              ` first-bytes=${clip(JSON.stringify(buf.subarray(0, 48).toString("latin1")), 120)}`,
          );
        }
        res.writeHead(ures.statusCode ?? 502, headers);
        res.end(buf);
        return;
      }
      const detail = patched.edits.map((e) => `${e.path}: ${e.applied}`).join(", ");
      reqLog(
        patched.changed > 0
          ? `   modify: ${patched.changed} replacement(s) (${detail})`
          : `   modify: no edit matched an existing property (${detail})`,
      );
      if (verbose) {
        for (const c of patched.changes.slice(0, LOG_MAX_CHANGES)) {
          reqLog(`   modify[log]: diff ${c.path}: ${clipJson(c.before)} -> ${clipJson(c.after)}`);
        }
        if (patched.changes.length > LOG_MAX_CHANGES) {
          reqLog(
            `   modify[log]: diff ... and ${patched.changes.length - LOG_MAX_CHANGES} more change(s)`,
          );
        }
      }
      const h = { ...headers };
      if (decoded) {
        delete h["content-encoding"];
      }
      const out = Buffer.from(patched.text, "utf8");
      h["content-length"] = String(out.length);
      h["x-mocknet-modified"] = String(patched.changed);
      res.writeHead(ures.statusCode ?? 502, h);
      if (kbps) {
        this.throttle(Readable.from([out]) as unknown as IncomingMessage, res, kbps);
      } else {
        res.end(out);
      }
    });
  }

  throttle(ures: IncomingMessage, res: ServerResponse, kbps: number): void {
    const bytesPer100ms = ((kbps * 1000) / 8) * 0.1;
    let buf = Buffer.alloc(0);
    let sending = false;
    const pump = (): void => {
      if (sending) {
        return;
      }
      sending = true;
      const send = (): void => {
        const n = Math.min(buf.length, Math.max(1, Math.round(bytesPer100ms)));
        const chunk = buf.slice(0, n);
        buf = buf.slice(n);
        if (chunk.length) {
          res.write(chunk);
        }
        if (buf.length) {
          setTimeout(send, 100);
        } else {
          sending = false;
        }
      };
      send();
    };
    ures.on("data", (c: Buffer) => {
      buf = Buffer.concat([buf, c]);
      pump();
    });
    ures.on("end", () => {
      const flush = (): void => {
        if (!buf.length) {
          res.end();
          return;
        }
        setTimeout(flush, 50);
      };
      flush();
    });
  }

  /* --- CONNECT (explicit proxy mode, https MITM) ------------------- */

  handleConnect(req: IncomingMessage, socket: Duplex, head: Buffer): void {
    const [hostHeader, portStr] = (req.url ?? "").split(":");
    const port = Number(portStr) || 443;
    const host = (hostHeader ?? "").toLowerCase();
    reqLog(`CONNECT ${host}:${port} (MITM)`);
    socket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
    const tlsSocket = new tls.TLSSocket(socket, {
      ecdhCurve: GROUPS,
      isServer: true,
      secureContext: (() => {
        try {
          return this.ca.secureContext(host);
        } catch {
          return this.defaultCtx;
        }
      })(),
    });
    tlsSocket.on("error", () => socket.destroy());
    if (head && head.length) {
      tlsSocket.unshift(head);
    }
    this.httpsHandler.emit("connection", tlsSocket);
  }
}
