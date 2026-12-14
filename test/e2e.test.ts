#!/usr/bin/env node
// End-to-end test: upstream echo server on 127.0.0.1:<ephemeral>,
// mocknet in explicit-proxy mode on 127.0.0.1:<ephemeral> (--no-hijack);
// requests carry Host: example.test:<upstream port>.
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import type { RequestOptions } from "node:http";
import os from "node:os";
import path from "node:path";
import { after, before, describe, test } from "node:test";

import type { ProxyHandle } from "./helpers.ts";
import {
  closeServer,
  freePort,
  listen,
  reqP,
  runCli,
  sleep,
  startProxy,
  stopProxy,
  waitForOutput,
} from "./helpers.ts";

describe("e2e: HTTP fault injection (explicit proxy mode)", () => {
  const caDir = fs.mkdtempSync(path.join(os.tmpdir(), "fp-ca-"));
  let cfgPath: string;
  let proxy: ProxyHandle;
  let proxyPort: number;
  let upHttp: http.Server;
  let upPort: number;

  const opts = (p: string): RequestOptions => ({
    headers: { host: `example.test:${upPort}` },
    host: "127.0.0.1",
    path: p,
    port: proxyPort,
  });

  before(async () => {
    upPort = await freePort();
    proxyPort = await freePort();

    // --- upstream echo server on 127.0.0.1 ---
    const up = { "content-type": "text/plain" };
    upHttp = http.createServer((rq, rs) => {
      rs.writeHead(200, up);
      rs.end(`HTTP-OK ${rq.method} ${rq.url}`);
    });
    await listen(upHttp, upPort, "127.0.0.1");

    cfgPath = path.join(caDir, "faults.json");
    fs.writeFileSync(
      cfgPath,
      JSON.stringify(
        {
          rules: [
            {
              action: { json: { error: "injected" }, status: 500, type: "respond" },
              name: "api-500",
              path: `http://example.test:${upPort}/api/**/*`,
            },
            {
              action: { retry_after: 42, status: 503 },
              method: ["PUT", "POST"],
              name: "put-500",
              path: `http://example.test:${upPort}/echo`,
            },
            {
              action: { mode: "connection_refused", type: "fail" },
              name: "dead",
              path: `http://example.test:${upPort}/dead`,
            },
            {
              action: { mode: "timeout", timeout_ms: 2000, type: "fail" },
              name: "hang",
              path: `http://example.test:${upPort}/hang`,
            },
            {
              action: { mode: "connection_reset", type: "fail" },
              name: "reset",
              path: `http://example.test:${upPort}/reset`,
            },
            {
              action: { mode: "dns_failure", type: "fail" },
              name: "dns",
              path: `http://example.test:${upPort}/dnsfail`,
            },
            {
              action: { jitter_ms: 0, latency_ms: 800, type: "passthrough" },
              name: "slow",
              path: `http://example.test:${upPort}/slow`,
            },
            {
              method: "GET",
              name: "seq",
              path: `http://example.test:${upPort}/seq`,
              sequence: [{ status: 500 }, { status: 502 }, { type: "passthrough" }],
            },
            // everything else on the host: untouched passthrough
          ],
          upstream: { "example.test": "127.0.0.1" },
        },
        null,
        2,
      ),
    );

    // --- start proxy: --no-hijack, HTTP only via --listen ---
    proxy = startProxy([
      "run",
      "-c",
      cfgPath,
      "--no-hijack",
      "--listen",
      String(proxyPort),
      "--ca-dir",
      caDir,
    ]);
    await waitForOutput(proxy, /ready\./);
  });

  after(async () => {
    await stopProxy(proxy);
    await closeServer(upHttp);
  });

  test("dry-run exits 0", async () => {
    const { code, out } = await runCli(["run", "-c", cfgPath, "--dry-run"]);
    assert.equal(code, 0, out);
  });

  test("check finds put-500 for POST /echo", async () => {
    const { out } = await runCli([
      "check",
      "-c",
      cfgPath,
      "POST",
      `http://example.test:${upPort}/echo`,
    ]);
    assert.match(out, /put-500/, out);
  });

  test("passthrough GET /ok", async () => {
    const r = await reqP(http, opts("/ok"));
    assert.equal(r.status, 200, JSON.stringify(r));
    assert.equal(r.body, "HTTP-OK GET /ok");
  });

  test("respond 500 + json", async () => {
    const r = await reqP(http, opts("/api/v1/users"));
    assert.equal(r.status, 500, JSON.stringify(r));
    assert.equal((JSON.parse(r.body) as { error: string }).error, "injected");
  });

  test("method filter: GET /echo passes through, POST /echo -> 503", async () => {
    const g = await reqP(http, opts("/echo"));
    assert.equal(g.status, 200, JSON.stringify(g));
    const p = await reqP(http, { ...opts("/echo"), method: "POST" }, "x=1");
    assert.equal(p.status, 503, JSON.stringify(p));
  });

  test("connection_refused fails fast", async () => {
    await assert.rejects(reqP(http, opts("/dead")));
  });

  test("timeout hangs (still open at 500ms)", async () => {
    const req = reqP(http, opts("/hang"));
    const settled = req.then(
      () => false,
      () => false,
    );
    const stillPending = await Promise.race([settled, sleep(500).then(() => true)]);
    assert.ok(stillPending, "request should still be pending after 500ms");
  });

  test("connection_reset and dns_failure fail", async () => {
    await assert.rejects(reqP(http, opts("/reset")));
    await assert.rejects(reqP(http, opts("/dnsfail")));
  });

  test("latency_ms ~800", async () => {
    const t0 = Date.now();
    await reqP(http, opts("/slow"));
    const dt = Date.now() - t0;
    assert.ok(dt >= 750 && dt < 2500, `expected ~800ms, got ${dt}ms`);
  });

  test("sequence 500,502,200,500", async () => {
    const seqRes: (number | undefined)[] = [];
    for (let i = 0; i < 4; i++) {
      seqRes.push((await reqP(http, opts("/seq"))).status);
    }
    assert.deepEqual(seqRes, [500, 502, 200, 500]);
  });

  test("explicit-proxy absolute-form matching", async () => {
    const r = await reqP(http, {
      host: "127.0.0.1",
      path: `http://example.test:${upPort}/api/x`,
      port: proxyPort,
    });
    assert.equal(r.status, 500, JSON.stringify(r));
  });
});
