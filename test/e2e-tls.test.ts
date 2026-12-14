// HTTPS MITM end-to-end test:
//   client (trusts mocknet CA) -> mocknet [TLS MITM, SNI=example.test]
//   -> upstream https://127.0.0.1:<ephemeral>
import assert from "node:assert/strict";
import fs from "node:fs";
import type { RequestOptions } from "node:https";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import { after, before, describe, test } from "node:test";

import { CertAuthority } from "../src/cert.ts";
import type { ProxyHandle } from "./helpers.ts";
import {
  closeServer,
  freePort,
  listen,
  reqP,
  startProxy,
  stopProxy,
  waitForOutput,
} from "./helpers.ts";

describe("e2e: HTTPS MITM (--tls-listen, SNI-routed)", () => {
  const caDir = fs.mkdtempSync(path.join(os.tmpdir(), "fp-ca-tls-"));
  let caPem: string;
  let cfgPath: string;
  let proxy: ProxyHandle;
  let proxyTlsPort: number;
  let up: https.Server;
  let upPort: number;

  const opts = (p: string): RequestOptions => ({
    headers: { host: `example.test:${upPort}` },
    host: "127.0.0.1",
    path: p,
    port: proxyTlsPort,
    servername: "example.test",
  });

  before(async () => {
    const ca = new CertAuthority(caDir);
    caPem = fs.readFileSync(path.join(caDir, "ca.crt")).toString();
    upPort = await freePort();
    proxyTlsPort = await freePort();
    const proxyHttpPort = await freePort();

    // upstream https server with its own cert (proxy trusts it via rejectUnauthorized:false)
    const upCert = ca.leaf("example.test"); // any valid cert works upstream
    up = https.createServer({ cert: upCert.cert, key: upCert.key }, (q, r) => {
      r.writeHead(200);
      r.end("HTTPS-OK " + q.method + " " + q.url);
    });
    await listen(up, upPort, "127.0.0.1");

    cfgPath = path.join(caDir, "faults.json");
    fs.writeFileSync(
      cfgPath,
      JSON.stringify(
        {
          rules: [
            {
              action: { json: { error: "injected" }, status: 500, type: "respond" },
              name: "api-500",
              path: `https://example.test:${upPort}/api/**/*`,
            },
            {
              action: { mode: "connection_refused", type: "fail" },
              name: "unreachable",
              path: `https://example.test:${upPort}/dead`,
            },
          ],
          upstream: { "example.test": "127.0.0.1" },
        },
        null,
        2,
      ),
    );

    proxy = startProxy([
      "run",
      "-c",
      cfgPath,
      "--no-hijack",
      "--listen",
      String(proxyHttpPort),
      "--tls-listen",
      String(proxyTlsPort),
      "--ca-dir",
      caDir,
    ]);
    await waitForOutput(proxy, /ready\./);
  });

  after(async () => {
    await stopProxy(proxy);
    await closeServer(up);
  });

  // client talks to the proxy TLS port but with SNI/Host example.test:<upPort>
  test("https respond 500 (MITM cert trusted)", async () => {
    const r = await reqP(https, opts("/api/v1/x"), null, caPem);
    assert.equal(r.status, 500, JSON.stringify(r));
    assert.equal((JSON.parse(r.body) as { error: string }).error, "injected");
  });

  test("https passthrough to real upstream", async () => {
    const r = await reqP(https, opts("/health"), null, caPem);
    assert.equal(r.status, 200, JSON.stringify(r));
    assert.equal(r.body, "HTTPS-OK GET /health");
  });

  test("https fail/connection_refused", async () => {
    await assert.rejects(reqP(https, opts("/dead"), null, caPem));
  });
});
