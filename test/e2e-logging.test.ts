#!/usr/bin/env node
// Tests for the split logging: per-request ("query") lines go to the request
// log file (size-capped, rotated to .1), the terminal keeps only
// config/lifecycle logs. Also covers --log-file - (stderr, legacy mode).
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import type { RequestOptions } from "node:http";
import os from "node:os";
import path from "node:path";
import { after, before, describe, test } from "node:test";

import { parseLogSize } from "../src/log.ts";
import type { ProxyHandle, Resp } from "./helpers.ts";
import {
  closeServer,
  freePort,
  listen,
  reqP,
  sleep,
  startProxy,
  stopProxy,
  waitForOutput,
} from "./helpers.ts";

describe("parseLogSize", () => {
  test("bytes / K / M / G / KB", () => {
    assert.equal(parseLogSize("1048576"), 1048576);
    assert.equal(parseLogSize("512K"), 512 * 1024);
    assert.equal(parseLogSize("10M"), 10 * 1024 * 1024);
    assert.equal(parseLogSize("10m"), 10 * 1024 * 1024);
    assert.equal(parseLogSize("1G"), 1024 ** 3);
    assert.equal(parseLogSize("2KB"), 2 * 1024);
  });
});

describe("split request logging", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "fp-logging-"));
  const caDir = path.join(tmp, "ca");
  const logFile = path.join(tmp, "requests.log");
  const cfgPath = path.join(tmp, "faults.json");
  let up: http.Server;
  let upPort: number;

  // absolute-form request through the explicit HTTP proxy port
  function viaProxy(port: number, urlPath: string): Promise<Resp> {
    const u = new URL(urlPath);
    const opts: RequestOptions = {
      headers: { host: u.host },
      host: "127.0.0.1",
      method: "GET",
      path: urlPath,
      port,
    };
    return reqP(http, opts);
  }

  before(async () => {
    // upstream echo server the no-match passthrough can reach
    upPort = await freePort();
    up = http.createServer((rq, rs) => {
      rs.writeHead(200, { "content-type": "text/plain" });
      rs.end(`UP ${rq.method} ${rq.url}`);
    });
    await listen(up, upPort, "127.0.0.1");

    fs.writeFileSync(
      cfgPath,
      JSON.stringify({
        rules: {
          "api-500": {
            action: { json: { error: "injected" }, status: 500 },
            path: "http://example.test/api/**",
          },
        },
        upstream: { "example.test": `127.0.0.1:${upPort}` },
      }),
    );
  });

  after(async () => {
    await closeServer(up);
  });

  describe("request log file + rotation (--log-file, --max-log-size)", () => {
    let port: number;
    let proxy: ProxyHandle;

    before(async () => {
      port = await freePort();
      proxy = startProxy([
        "run",
        "-c",
        cfgPath,
        "--no-hijack",
        "--listen",
        String(port),
        "--ca-dir",
        caDir,
        "--log-file",
        logFile,
        "--max-log-size",
        "1K",
      ]);
      await waitForOutput(proxy, /ready\./);
    });

    after(async () => {
      await stopProxy(proxy);
    });

    test("startup announces the request log file on the terminal", () => {
      assert.ok(proxy.out().includes(`request log: ${logFile}`), proxy.out());
      assert.ok(proxy.out().includes("max 1 KiB"), proxy.out());
    });

    test("terminal shows config/lifecycle logs", () => {
      assert.match(proxy.err(), /listening on 127\.0\.0\.1:/, proxy.err());
      assert.match(proxy.out(), /rule\(s\) loaded/, proxy.out());
    });

    test("matching request got the injected response", async () => {
      const r = await viaProxy(port, "http://example.test/api/one");
      assert.equal(r.status, 500, `${r.status} ${r.body}`);
    });

    test("non-matching request passed through", async () => {
      const r = await viaProxy(port, "http://example.test/other");
      assert.equal(r.status, 200, `${r.status} ${r.body}`);
      assert.ok(r.body.startsWith("UP "), r.body);
    });

    test("terminal has NO per-request lines; file has MATCH/responded/no-match", async () => {
      await sleep(300);
      assert.ok(!/no match|MATCH|responded|rewrite|CONNECT/.test(proxy.err()), proxy.err());
      assert.ok(fs.existsSync(logFile));
      const log1 = fs.readFileSync(logFile, "utf8");
      assert.match(log1, /-> MATCH api-500 GET http:\/\/example\.test\/api\/one/, log1);
      assert.match(log1, /responded 500/, log1);
      assert.match(log1, /-- no match  GET http:\/\/example\.test\/other/, log1);
    });

    test("log rotates to .1 once the 1K cap is hit, terminal notes it", async () => {
      // push past the 1K cap -> rotation to .1 (size check runs at most every 250ms)
      for (let i = 0; i < 12; i++) {
        await viaProxy(port, `http://example.test/api/n${i}`);
        await sleep(300);
      }
      assert.ok(fs.existsSync(logFile + ".1"), "no .1 rotated file");
      assert.ok(fs.statSync(logFile + ".1").size >= 1024);
      assert.ok(
        fs.statSync(logFile).size < 1024 + 300,
        `active log ${fs.statSync(logFile).size} bytes`,
      );
      assert.match(proxy.err(), /rotated to/, proxy.err());
      assert.ok(!/no match|MATCH/.test(proxy.err()), proxy.err());
      assert.match(fs.readFileSync(logFile, "utf8"), /MATCH api-500/);
    });
  });

  describe("--log-file - : legacy mode, request lines on stderr", () => {
    let port: number;
    let proxy: ProxyHandle;

    before(async () => {
      port = await freePort();
      proxy = startProxy([
        "run",
        "-c",
        cfgPath,
        "--no-hijack",
        "--listen",
        String(port),
        "--ca-dir",
        caDir,
        "--log-file",
        "-",
      ]);
      await waitForOutput(proxy, /ready\./);
    });

    after(async () => {
      await stopProxy(proxy);
    });

    test("MATCH/no-match lines go to stderr, no log file is written", async () => {
      const logFile2 = path.join(tmp, "requests2.log");
      await viaProxy(port, "http://example.test/api/legacy");
      await viaProxy(port, "http://example.test/legacy-passthrough");
      await sleep(300);
      assert.match(proxy.err(), /-> MATCH api-500/, proxy.err());
      assert.match(proxy.err(), /-- no match/, proxy.err());
      assert.ok(!fs.existsSync(logFile2));
      assert.ok(!fs.existsSync(path.join(caDir, "mocknet.log")));
    });
  });

  describe("default destination is <ca-dir>/mocknet.log", () => {
    let port: number;
    let proxy: ProxyHandle;

    before(async () => {
      port = await freePort();
      proxy = startProxy([
        "run",
        "-c",
        cfgPath,
        "--no-hijack",
        "--listen",
        String(port),
        "--ca-dir",
        caDir,
      ]);
      await waitForOutput(proxy, /ready\./);
    });

    after(async () => {
      await stopProxy(proxy);
    });

    test("default request log is <ca-dir>/mocknet.log", async () => {
      await viaProxy(port, "http://example.test/api/default-dest");
      await sleep(300);
      const def = path.join(caDir, "mocknet.log");
      assert.ok(fs.existsSync(def));
      assert.match(fs.readFileSync(def, "utf8"), /MATCH api-500/);
    });
  });
});
