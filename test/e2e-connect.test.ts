// CONNECT (explicit proxy) + hosts hijack/restore + misc CLI tests.
import assert from "node:assert/strict";
import fs from "node:fs";
import https from "node:https";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { after, before, describe, test } from "node:test";
import tls from "node:tls";

import { CertAuthority } from "../src/cert.ts";
import { installHostsBlock, restoreHostsFile } from "../src/hosts.ts";
import type { ProxyHandle } from "./helpers.ts";
import {
  closeServer,
  freePort,
  listen,
  runCli,
  startProxy,
  stopProxy,
  waitForOutput,
} from "./helpers.ts";

describe("hosts block install/restore (unit)", () => {
  const hostsFile = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "fp-h-")), "hosts");
  fs.writeFileSync(hostsFile, "127.0.0.1\tlocalhost\n::1\tlocalhost\n");

  test("install adds the mocknet block", () => {
    installHostsBlock(["a.test", "b.test"], hostsFile);
    const t = fs.readFileSync(hostsFile, "utf8");
    assert.match(t, /127\.0\.0\.1\ta\.test/);
    assert.match(t, /127\.0\.0\.1\tb\.test/);
    assert.match(t, /::1\tlocalhost/);
  });

  test("reinstall does not duplicate entries", () => {
    installHostsBlock(["a.test", "b.test"], hostsFile);
    const t = fs.readFileSync(hostsFile, "utf8");
    assert.equal((t.match(/a\.test/g) || []).length, 1, t);
  });

  test("restore removes the block, keeps the rest", () => {
    restoreHostsFile(hostsFile);
    const t = fs.readFileSync(hostsFile, "utf8");
    assert.ok(!t.includes("a.test"), t);
    assert.match(t, /::1\tlocalhost/);
  });

  test("CLI restore exits 0 and cleans a stray block", async () => {
    fs.writeFileSync(
      hostsFile,
      "127.0.0.1\tlocalhost\n# --- mocknet BEGIN (do not edit) ---\n127.0.0.1\tstray.test\n# --- mocknet END ---\n",
    );
    const { code } = await runCli(["restore", "--hosts-file", hostsFile]);
    assert.equal(code, 0);
    assert.ok(!fs.readFileSync(hostsFile, "utf8").includes("stray.test"));
  });
});

describe("CONNECT MITM (explicit-proxy mode)", () => {
  const caDir = fs.mkdtempSync(path.join(os.tmpdir(), "fp-ca-con-"));
  let caPem: string;
  let cfgPath: string;
  let proxy: ProxyHandle;
  let proxyPort: number;
  let up: https.Server;
  let upPort: number;

  // raw CONNECT + TLS handshake + HTTP/1.1 request, trusting the CA
  const connectAnd = (reqLine: string): Promise<string> =>
    new Promise((resolve, reject) => {
      const sock = net.connect(proxyPort, "127.0.0.1", () => {
        sock.write(
          `CONNECT example.test:${upPort} HTTP/1.1\r\nHost: example.test:${upPort}\r\n\r\n`,
        );
      });
      let buf = "";
      sock.on("data", function onData(c: Buffer) {
        buf += c.toString();
        if (!buf.includes("\r\n\r\n")) {
          return;
        }
        sock.off("data", onData);
        const tlsSock = tls.connect(
          { ca: caPem, rejectUnauthorized: true, servername: "example.test", socket: sock },
          () => {
            tlsSock.write(reqLine);
            let h = "";
            tlsSock.on("data", (cc: Buffer) => {
              h += cc.toString();
              if (/\r\n\r\n/.test(h)) {
                resolve(h);
                tlsSock.destroy();
              }
            });
          },
        );
        tlsSock.on("error", reject);
      });
      sock.on("error", reject);
      const timer = setTimeout(() => reject(new Error("timeout")), 5000);
      timer.unref();
    });

  before(async () => {
    upPort = await freePort();
    proxyPort = await freePort();

    cfgPath = path.join(caDir, "faults.json");
    fs.writeFileSync(
      cfgPath,
      JSON.stringify(
        {
          rules: [
            {
              action: { body: "boom", status: 500 },
              name: "api-500",
              path: `https://example.test:${upPort}/api/**/*`,
            },
          ],
          upstream: { "example.test": "127.0.0.1" },
        },
        null,
        2,
      ),
    );

    // upstream https on 127.0.0.1:<upPort>
    const leaf = new CertAuthority(caDir).leaf("example.test");
    up = https.createServer({ cert: leaf.cert, key: leaf.key }, (q, r) => {
      r.writeHead(200);
      r.end("HTTPS-OK " + q.method + " " + q.url);
    });
    await listen(up, upPort, "127.0.0.1");
    caPem = fs.readFileSync(path.join(caDir, "ca.crt")).toString();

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
    await closeServer(up);
  });

  test("CONNECT + MITM: rule matched -> 500 boom", async () => {
    const h = await connectAnd(
      `GET /api/x HTTP/1.1\r\nHost: example.test:${upPort}\r\nConnection: close\r\n\r\n`,
    );
    assert.match(h, /^HTTP\/1\.1 500/, h.split("\r\n")[0]);
    assert.match(h, /boom/);
  });

  test("CONNECT + MITM: passthrough to upstream", async () => {
    const h = await connectAnd(
      `GET /health HTTP/1.1\r\nHost: example.test:${upPort}\r\nConnection: close\r\n\r\n`,
    );
    assert.match(h, /^HTTP\/1\.1 200/, h.split("\r\n")[0]);
    assert.match(h, /HTTPS-OK GET \/health/);
  });
});
