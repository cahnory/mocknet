// Full hijack-mode test: real /etc/hosts edit, ports 80/443, hot reload, cleanup on SIGINT.
// Not part of the default `pnpm test` glob (needs root, touches /etc/hosts):
//   sudo pnpm test:hijack     (== node --test test/e2e-hijack.ts)
// The suite skips itself automatically when not run as root.
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import { after, before, describe, test } from "node:test";

import { CertAuthority } from "../src/cert.ts";
import { restoreHostsFile } from "../src/hosts.ts";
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

const isRoot = typeof process.getuid === "function" && process.getuid() === 0;

describe("hijack mode on the real /etc/hosts", () => {
  // No silent skip: without root this suite must FAIL, not pass quietly.
  test("requires root", () => {
    assert.ok(
      isRoot,
      "hijack mode edits /etc/hosts and binds ports 80/443 — run as root, e.g. `sudo pnpm test`",
    );
  });

  describe("with root privileges", { skip: !isRoot && "needs root (sudo pnpm test)" }, () => {
    const caDir = fs.mkdtempSync(path.join(os.tmpdir(), "fp-ca-hij-"));
    let caPem: string;
    let cfgPath: string;
    let hostsBefore: string;
    let proxy: ProxyHandle;
    let up443: https.Server;
    let up80: http.Server;
    let upHttpPort: number;
    let upTlsPort: number;

    // 127.0.0.2 is not bindable everywhere, so the upstreams live on 127.0.0.1
    // with ephemeral ports; the upstream pins carry the ports. Two hostnames are
    // used because a pin is per-host (http and https upstreams differ).
    const writeCfg = (withDeadRule: boolean, withExtraHost = false): void => {
      const tmp = cfgPath + ".tmp";
      fs.writeFileSync(
        tmp,
        JSON.stringify(
          {
            rules: [
              {
                action: { body: "boom", status: 500 },
                name: "api-500",
                path: "*://example.test/api/**/*",
              },
              {
                action: { body: "boom", status: 500 },
                name: "secure-500",
                path: "*://secure.test/api/**/*",
              },
              ...(withDeadRule
                ? [
                    {
                      action: { mode: "connection_refused", type: "fail" },
                      name: "dead",
                      path: "*://example.test/dead",
                    },
                  ]
                : []),
              ...(withExtraHost
                ? [
                    {
                      action: { body: "extra", status: 500 },
                      name: "extra-500",
                      path: "*://extra.test/api/**/*",
                    },
                  ]
                : []),
            ],
            upstream: {
              "example.test": `127.0.0.1:${upHttpPort}`,
              "secure.test": `127.0.0.1:${upTlsPort}`,
            },
          },
          null,
          2,
        ),
      );
      fs.renameSync(tmp, cfgPath); // atomic: the proxy never reads a half-written file
    };

    before(async () => {
      // drop any stale block left by a previous crashed run, so the
      // "restored" comparison at the end is meaningful
      restoreHostsFile("/etc/hosts");
      hostsBefore = fs.readFileSync("/etc/hosts", "utf8");

      const leaf = new CertAuthority(caDir).leaf("example.test");
      caPem = fs.readFileSync(path.join(caDir, "ca.crt")).toString();
      upHttpPort = await freePort();
      upTlsPort = await freePort();

      up80 = http.createServer((q, r) => {
        r.writeHead(200);
        r.end("HTTP-OK " + q.method + " " + q.url);
      });
      up443 = https.createServer({ cert: leaf.cert, key: leaf.key }, (q, r) => {
        r.writeHead(200);
        r.end("HTTPS-OK " + q.method + " " + q.url);
      });
      await listen(up80, upHttpPort, "127.0.0.1");
      await listen(up443, upTlsPort, "127.0.0.1");

      cfgPath = path.join(caDir, "faults.json");
      writeCfg(false);

      proxy = startProxy(["run", "-c", cfgPath, "--ca-dir", caDir]);
      await waitForOutput(proxy, /ready\./);
    });

    after(async () => {
      await stopProxy(proxy, "SIGINT");
      await closeServer(up80);
      await closeServer(up443);
    });

    test("/etc/hosts hijacked for both target hosts", () => {
      const hostsDuring = fs.readFileSync("/etc/hosts", "utf8");
      assert.match(hostsDuring, /127\.0\.0\.1\texample\.test/, hostsDuring);
      assert.match(hostsDuring, /127\.0\.0\.1\tsecure\.test/, hostsDuring);
    });

    test("http hijack -> rule 500", async () => {
      const r = await reqP(http, { host: "example.test", path: "/api/x", port: 80 });
      assert.equal(r.status, 500, JSON.stringify(r));
      assert.equal(r.body, "boom");
    });

    test("http hijack -> passthrough", async () => {
      const r = await reqP(http, { host: "example.test", path: "/health", port: 80 });
      assert.equal(r.status, 200, JSON.stringify(r));
      assert.equal(r.body, "HTTP-OK GET /health");
    });

    test("https hijack + MITM -> rule 500", async () => {
      const r = await reqP(https, { host: "secure.test", path: "/api/x", port: 443 }, null, caPem);
      assert.equal(r.status, 500, JSON.stringify(r));
      assert.equal(r.body, "boom");
    });

    test("https hijack + MITM -> passthrough", async () => {
      const r = await reqP(https, { host: "secure.test", path: "/health", port: 443 }, null, caPem);
      assert.equal(r.status, 200, JSON.stringify(r));
      assert.equal(r.body, "HTTPS-OK GET /health");
    });

    test("hot reload applies a new rule", async () => {
      writeCfg(true);
      await waitForOutput(proxy, /reloaded config \(3 rules\)/);
      await assert.rejects(reqP(http, { host: "example.test", path: "/dead", port: 80 }));
    });

    test("hot reload hijacks a newly added host in /etc/hosts", async () => {
      writeCfg(true, true);
      await waitForOutput(proxy, /reloaded config \(4 rules\)/);
      await waitForOutput(proxy, /hijack updated in \/etc\/hosts: \+extra\.test/);
      const hostsDuring = fs.readFileSync("/etc/hosts", "utf8");
      assert.match(hostsDuring, /127\.0\.0\.1\textra\.test/, hostsDuring);
      // and the new host actually reaches the proxy through the hijack
      const r = await reqP(http, { host: "extra.test", path: "/api/x", port: 80 });
      assert.equal(r.status, 500, JSON.stringify(r));
      assert.equal(r.body, "extra");
    });

    test("hot reload unhijacks a host whose rule was removed", async () => {
      writeCfg(false);
      await waitForOutput(proxy, /reloaded config \(2 rules\)/);
      await waitForOutput(proxy, /hijack updated in \/etc\/hosts: -extra\.test/);
      const hostsDuring = fs.readFileSync("/etc/hosts", "utf8");
      assert.doesNotMatch(hostsDuring, /127\.0\.0\.1\textra\.test/, hostsDuring);
      // example.test must still be hijacked
      assert.match(hostsDuring, /127\.0\.0\.1\texample\.test/, hostsDuring);
    });

    test("/etc/hosts restored on SIGINT", async () => {
      await stopProxy(proxy, "SIGINT");
      const hostsAfter = fs.readFileSync("/etc/hosts", "utf8");
      assert.ok(!/mocknet BEGIN/.test(hostsAfter), hostsAfter);
      assert.equal(hostsAfter, hostsBefore);
    });
  });
});
