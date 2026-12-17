#!/usr/bin/env node
// "throttle" option of passthrough/modify actions:
//   unit: preset resolution, custom knobs, explicit-key override, validation
//         errors, schema enum in sync with THROTTLE_PRESETS
//   e2e:  client -> mocknet (explicit proxy) -> upstream 127.0.0.1:<port>;
//         a preset adds latency, a custom bandwidth_kbps caps the download.
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import type { RequestOptions } from "node:http";
import os from "node:os";
import path from "node:path";
import { after, before, describe, test } from "node:test";

import { loadConfig, THROTTLE_PRESETS } from "../src/config.ts";
import type { ProxyHandle } from "./helpers.ts";
import {
  closeServer,
  freePort,
  listen,
  reqP,
  root,
  runCli,
  startProxy,
  stopProxy,
  waitForOutput,
} from "./helpers.ts";

/* ------------------------- unit: config validation --------------------- */

describe("unit: throttle config validation", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "fp-thr-cfg-"));
  const write = (rules: unknown): string => {
    const p = path.join(dir, `c-${Math.random().toString(36).slice(2)}.json`);
    fs.writeFileSync(p, JSON.stringify({ rules }));
    return p;
  };
  const firstAction = (rules: unknown) => loadConfig(write(rules)).rules[0]!.action;

  test("preset name resolves into the network knobs and is kept raw", () => {
    const a = firstAction({
      r: { action: { throttle: "slow-3g", type: "passthrough" }, path: "https://h.test/**" },
    });
    assert.equal(a.type, "passthrough");
    if (a.type !== "passthrough") {
      return;
    }
    assert.equal(a.throttle, "slow-3g");
    assert.equal(a.latency_ms, THROTTLE_PRESETS["slow-3g"]!.latency_ms);
    assert.equal(a.bandwidth_kbps, THROTTLE_PRESETS["slow-3g"]!.bandwidth_kbps);
    assert.equal(a.jitter_ms, 0);
    assert.equal(a.drop_rate, 0);
  });

  test("custom object resolves (any subset of knobs)", () => {
    const a = firstAction({
      r: {
        action: { throttle: { bandwidth_kbps: 64, latency_ms: 2000 }, type: "passthrough" },
        path: "https://h.test/**",
      },
    });
    assert.equal(a.type, "passthrough");
    if (a.type !== "passthrough") {
      return;
    }
    assert.deepEqual(a.throttle, { bandwidth_kbps: 64, latency_ms: 2000 });
    assert.equal(a.latency_ms, 2000);
    assert.equal(a.bandwidth_kbps, 64);
    assert.equal(a.jitter_ms, 0);
  });

  test("explicit keys next to a preset override it", () => {
    const a = firstAction({
      r: {
        action: { drop_rate: 0.1, latency_ms: 50, throttle: "slow-3g", type: "passthrough" },
        path: "https://h.test/**",
      },
    });
    assert.equal(a.type, "passthrough");
    if (a.type !== "passthrough") {
      return;
    }
    assert.equal(a.latency_ms, 50); // overridden
    assert.equal(a.drop_rate, 0.1); // explicit
    assert.equal(a.bandwidth_kbps, THROTTLE_PRESETS["slow-3g"]!.bandwidth_kbps); // from preset
  });

  test("unknown preset name is rejected and lists the available ones", () => {
    assert.throws(
      () =>
        firstAction({
          r: { action: { throttle: "5g", type: "passthrough" }, path: "https://h.test/**" },
        }),
      /unknown throttle preset "5g".*edge/,
    );
  });

  test("unknown key in a custom throttle object is rejected", () => {
    assert.throws(
      () =>
        firstAction({
          r: {
            action: { throttle: { latency: 100 }, type: "passthrough" },
            path: "https://h.test/**",
          },
        }),
      /unknown throttle key "latency"/,
    );
  });

  test("drop_rate is validated to 0..1 (throttle object and top level)", () => {
    assert.throws(
      () =>
        firstAction({
          r: {
            action: { throttle: { drop_rate: 2 }, type: "passthrough" },
            path: "https://h.test/**",
          },
        }),
      /0\.\.1/,
    );
    assert.throws(
      () =>
        firstAction({
          r: {
            action: { drop_rate: 1.5, type: "passthrough" },
            path: "https://h.test/**",
          },
        }),
      /drop_rate.*0\.\.1/,
    );
  });

  test("throttle works on modify and on sequence steps", () => {
    const a = firstAction({
      r: {
        path: "https://h.test/**",
        sequence: [
          { throttle: "edge", type: "passthrough" },
          { set: { "$.a": 1 }, throttle: { latency_ms: 10 }, type: "modify" },
        ],
      },
    });
    assert.equal(a.type, "sequence");
    if (a.type !== "sequence") {
      return;
    }
    const [s0, s1] = a.steps;
    assert.equal(s0!.type, "passthrough");
    if (s0!.type === "passthrough") {
      assert.equal(s0!.latency_ms, THROTTLE_PRESETS["edge"]!.latency_ms);
    }
    assert.equal(s1!.type, "modify");
    if (s1!.type === "modify") {
      assert.equal(s1!.latency_ms, 10);
      assert.deepEqual(s1!.throttle, { latency_ms: 10 });
    }
  });

  test("schema enum lists exactly the THROTTLE_PRESETS names", () => {
    const schema = JSON.parse(fs.readFileSync(path.join(root, "mocknet.schema.json"), "utf8")) as {
      $defs: { throttle: { oneOf: [{ enum?: string[] }, { type: string }] } };
    };
    const enumNames = schema.$defs.throttle.oneOf[0].enum;
    assert.ok(enumNames, "schema $defs.throttle must have a preset enum");
    assert.deepEqual([...enumNames].sort(), Object.keys(THROTTLE_PRESETS).sort());
  });
});

/* ------------------------- e2e: throttled passthrough ------------------ */

describe("e2e: throttle presets and custom bandwidth", () => {
  const caDir = fs.mkdtempSync(path.join(os.tmpdir(), "fp-thr-ca-"));
  const BIG = 30_000; // bytes served by /big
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

    upHttp = http.createServer((rq, rs) => {
      if (rq.url === "/big") {
        rs.writeHead(200, { "content-type": "application/octet-stream" });
        rs.end(Buffer.alloc(BIG, 0x61)); // 30 KB of 'a'
        return;
      }
      rs.writeHead(200, { "content-type": "text/plain" });
      rs.end(`HTTP-OK ${rq.method} ${rq.url}`);
    });
    await listen(upHttp, upPort, "127.0.0.1");

    cfgPath = path.join(caDir, "faults.json");
    fs.writeFileSync(
      cfgPath,
      JSON.stringify({
        rules: {
          capped: {
            // 240 kbps = 30 KB/s -> the 30 KB body takes ~1s to download
            action: { throttle: { bandwidth_kbps: 240 }, type: "passthrough" },
            path: `http://example.test:${upPort}/big`,
          },
          slow: {
            action: { throttle: "slow-3g", type: "passthrough" }, // latency_ms: 400
            path: `http://example.test:${upPort}/slow`,
          },
        },
        upstream: { "example.test": "127.0.0.1" },
      }),
    );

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

  test("untouched path is fast", async () => {
    const t0 = Date.now();
    const r = await reqP(http, opts("/ok"));
    const dt = Date.now() - t0;
    assert.equal(r.status, 200);
    assert.equal(r.body, "HTTP-OK GET /ok");
    assert.ok(dt < 500, `expected fast passthrough, got ${dt}ms`);
  });

  test("preset slow-3g adds ~400ms latency", async () => {
    const t0 = Date.now();
    const r = await reqP(http, opts("/slow"));
    const dt = Date.now() - t0;
    assert.equal(r.status, 200, JSON.stringify(r));
    assert.ok(dt >= 350 && dt < 3000, `expected ~400ms, got ${dt}ms`);
  });

  test("custom bandwidth_kbps caps the download", async () => {
    const t0 = Date.now();
    const r = await reqP(http, opts("/big"));
    const dt = Date.now() - t0;
    assert.equal(r.status, 200, JSON.stringify(r));
    assert.equal(r.body.length, BIG, "body must arrive complete, just slower");
    // 240 kbps = 3000 B per 100ms tick -> 30 KB needs ~10 ticks ~= 1s
    assert.ok(dt >= 800 && dt < 10_000, `expected ~1s throttled download, got ${dt}ms`);
  });

  test("dry-run rejects an unknown preset", async () => {
    const bad = path.join(caDir, "bad.json");
    fs.writeFileSync(
      bad,
      JSON.stringify({
        rules: {
          r: { action: { throttle: "5g", type: "passthrough" }, path: "https://h.test/**" },
        },
      }),
    );
    const { code, out } = await runCli(["run", "-c", bad, "--dry-run"]);
    assert.notEqual(code, 0, out);
    assert.match(out, /unknown throttle preset "5g"/, out);
  });
});
