// rewrite end-to-end test:
//   client (trusts CA) -> mocknet [TLS MITM, SNI=local-app.test]
//   -> rewrite local-app.test -> app.test -> upstream https://127.0.0.1:<ephemeral>
// Also checks: rules match the ORIGINAL host only, rewrite applies in every
// profile (incl. rule-less "online"), hot-reload switches profile, and the
// upstream pin may carry a port ("app.test": "127.0.0.1:<port>").
import assert from "node:assert/strict";
import fs from "node:fs";
import type { RequestOptions } from "node:https";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import { after, before, describe, test } from "node:test";

import { CertAuthority } from "../src/cert.ts";
import { loadConfig } from "../src/config.ts";
import { matchRule } from "../src/match.ts";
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

describe("e2e: host rewrite over TLS MITM", () => {
  const caDir = fs.mkdtempSync(path.join(os.tmpdir(), "fp-ca-rw-"));
  let caPem: string;
  let cfgPath: string;
  let proxy: ProxyHandle;
  let proxyTlsPort: number;
  let up: https.Server;
  let upPort: number;

  const writeCfg = (activeProfile: string): void => {
    const tmp = cfgPath + ".tmp";
    fs.writeFileSync(
      tmp,
      JSON.stringify(
        {
          activeProfile,
          profiles: { fault: { rules: ["api-502"] }, online: { rules: [] } },
          rewrite: { "local-app.test": "app.test" },
          rules: {
            "api-502": {
              action: { body: "mocknet: bad gateway", status: 502, type: "respond" },
              path: "*://local-app.test/api/**",
            },
          },
          upstream: { "app.test": `127.0.0.1:${upPort}` }, // pin carries a port
        },
        null,
        2,
      ),
    );
    fs.renameSync(tmp, cfgPath); // atomic: proxy never reads a half-written file
  };

  // client talks TLS to the proxy but with SNI/Host of the ORIGINAL host
  const opts = (host: string, p: string): RequestOptions => ({
    headers: { host },
    host: "127.0.0.1",
    path: p,
    port: proxyTlsPort,
    servername: host,
  });

  before(async () => {
    const ca = new CertAuthority(caDir);
    caPem = fs.readFileSync(path.join(caDir, "ca.crt")).toString();
    upPort = await freePort();
    proxyTlsPort = await freePort();
    const proxyHttpPort = await freePort();

    // upstream https server standing in for the rewrite target (app.test)
    const upCert = ca.leaf("app.test");
    let lastSni = "";
    up = https.createServer({ cert: upCert.cert, key: upCert.key }, (q, r) => {
      r.writeHead(200, { "content-type": "text/plain" });
      r.end(`UPSTREAM sni=${lastSni} host=${q.headers.host} url=${q.url}`);
    });
    up.on("secureConnection", (s) => {
      lastSni = typeof s.servername === "string" ? s.servername : "";
    });
    await listen(up, upPort, "127.0.0.1");

    cfgPath = path.join(caDir, "faults.json");
    writeCfg("online");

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

  // unit-level: rewrite parsed, hijack hosts include the rewrite key
  test("rewrite parsed from config", () => {
    assert.equal(loadConfig(cfgPath).rewrite["local-app.test"], "app.test");
  });

  test("rewrite key included in hijack hosts", () => {
    assert.ok(loadConfig(cfgPath).allHosts.includes("local-app.test"));
  });

  test("rules match original host, not the rewrite target", () => {
    const fault = loadConfig(cfgPath, "fault");
    assert.equal(matchRule(fault, "GET", "https://local-app.test/api/x")?.rule.name, "api-502");
    assert.equal(matchRule(fault, "GET", "https://app.test/api/x"), null);
  });

  test("online: passthrough rewritten to app.test (Host+SNI rewritten, path kept)", async () => {
    const r = await reqP(https, opts("local-app.test", "/health"), null, caPem);
    assert.equal(r.status, 200, JSON.stringify(r));
    assert.match(r.body, /sni=app\.test/, r.body);
    assert.match(r.body, /host=app\.test/, r.body);
    assert.match(r.body, /url=\/health/, r.body);
  });

  test("hot-reload to fault profile: rule matches ORIGINAL host -> 502", async () => {
    writeCfg("fault");
    await waitForOutput(proxy, /reloaded config \(profile "fault", 1 rules\)/);
    const r = await reqP(https, opts("local-app.test", "/api/x"), null, caPem);
    assert.equal(r.status, 502, JSON.stringify(r));
    assert.match(r.body, /bad gateway/);
  });

  test("fault profile: non-matching path still rewritten passthrough -> 200", async () => {
    const r = await reqP(https, opts("local-app.test", "/health"), null, caPem);
    assert.equal(r.status, 200, JSON.stringify(r));
    assert.match(r.body, /host=app\.test/, r.body);
  });

  test("direct app.test traffic is NOT hit by local-app rules (prod-safe)", async () => {
    const r = await reqP(https, opts("app.test", "/api/x"), null, caPem);
    assert.equal(r.status, 200, JSON.stringify(r));
    assert.match(r.body, /host=app\.test/, r.body);
  });
});
