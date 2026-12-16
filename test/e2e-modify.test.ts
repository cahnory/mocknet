// modify action:
//   unit: path parsing, patchJson/patchBody (object, batch array, JSONL stream,
//         wildcards, missing leaf, non-JSON), config validation of "set"
//   e2e:  client -> mocknet (explicit proxy) -> upstream 127.0.0.1:<port>;
//         modify rules patch the real JSON responses (single doc, tRPC batch
//         array, JSONL stream, gzipped body), non-JSON passes through, headers
//         (content-length, x-mocknet-modified) are fixed up.
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import type { RequestOptions } from "node:http";
import os from "node:os";
import path from "node:path";
import { after, before, describe, test } from "node:test";
import zlib from "node:zlib";

import { loadConfig } from "../src/config.ts";
import { compileEdits, parseJsonPath, patchBody, patchJson } from "../src/modify.ts";
import type { ProxyHandle } from "./helpers.ts";
import {
  closeServer,
  freePort,
  listen,
  runCli,
  sleep,
  startProxy,
  stopProxy,
  waitForOutput,
} from "./helpers.ts";

/* ------------------------- unit: JSONPath parsing ------------------------ */

describe("unit: parseJsonPath (RFC 9535 subset)", () => {
  const kinds = (p: string) => parseJsonPath(p).map((s) => s.kind);
  test("child members, dot and bracket forms", () => {
    assert.deepEqual(kinds("$.result.data.codeTabEnabled"), ["child", "child", "child"]);
    assert.deepEqual(parseJsonPath("$.result")[0], { kind: "child", name: "result" });
    assert.deepEqual(parseJsonPath("$['a-b'][\"c\"]"), [
      { kind: "child", name: "a-b" },
      { kind: "child", name: "c" },
    ]);
  });

  test("wildcards and indices", () => {
    assert.deepEqual(kinds("$[*].result"), ["wildcard", "child"]);
    assert.deepEqual(kinds("$.result.*"), ["child", "wildcard"]);
    assert.deepEqual(parseJsonPath("$[0]"), [{ kind: "index", n: 0 }]);
    assert.deepEqual(parseJsonPath("$[-1]"), [{ kind: "index", n: -1 }]);
  });

  test("recursive descent", () => {
    assert.deepEqual(parseJsonPath("$..codeTabEnabled"), [
      { kind: "descendant", sel: { kind: "child", name: "codeTabEnabled" } },
    ]);
    assert.deepEqual(kinds("$..[*]"), ["descendant"]);
    assert.deepEqual(kinds("$..[0].x"), ["descendant", "child"]);
  });

  test("rejects what the subset does not cover", () => {
    assert.throws(() => parseJsonPath("result.data"), /must start with "\$"/);
    assert.throws(() => parseJsonPath(""), /must start with "\$"/);
    assert.throws(() => parseJsonPath("$[1:3]"), /slices/);
    assert.throws(() => parseJsonPath("$[?(@.x > 1)]"), /filters/);
    assert.throws(() => parseJsonPath("$."), /empty member name/);
    assert.throws(() => parseJsonPath("$[abc]"), /bad array index/);
    assert.throws(() => parseJsonPath("$['a"), /unterminated/);
    assert.throws(() => parseJsonPath("$x"), /expected "\." or "\["/);
  });
});

/* --------------------------- unit: patching ----------------------------- */

describe("unit: patchJson with JSONPath", () => {
  test("replaces an existing leaf", () => {
    const edits = compileEdits({ "$.result.data.codeTabEnabled": false }, "r");
    const r = patchJson({ result: { data: { codeTabEnabled: true, other: 1 } } }, edits);
    assert.equal(r.changed, 1);
    assert.deepEqual(r.changes, [
      { after: false, before: true, path: "$.result.data.codeTabEnabled" },
    ]);
    assert.deepEqual(JSON.parse(r.text), {
      result: { data: { codeTabEnabled: false, other: 1 } },
    });
  });

  test("wildcard $[*] patches every batch item that has the field, creates nothing", () => {
    const edits = compileEdits({ "$[*].result.data.codeTabEnabled": false }, "r");
    const doc = [
      { result: { data: { codeTabEnabled: true } } },
      { result: { data: { name: "user.session" } } }, // no codeTabEnabled
    ];
    const r = patchJson(doc, edits);
    assert.equal(r.changed, 1);
    assert.deepEqual(JSON.parse(r.text), [
      { result: { data: { codeTabEnabled: false } } },
      { result: { data: { name: "user.session" } } },
    ]);
  });

  test("$.. finds the member at any depth", () => {
    const edits = compileEdits({ "$..codeTabEnabled": false }, "r");
    const doc = { a: { b: [{ codeTabEnabled: true }] }, c: { codeTabEnabled: true } };
    const r = patchJson(doc, edits);
    assert.equal(r.changed, 2);
    assert.deepEqual(r.changes, [
      { after: false, before: true, path: "$..codeTabEnabled" },
      { after: false, before: true, path: "$..codeTabEnabled" },
    ]);
    assert.deepEqual(JSON.parse(r.text), {
      a: { b: [{ codeTabEnabled: false }] },
      c: { codeTabEnabled: false },
    });
  });

  test("missing path matches nothing, creates nothing", () => {
    const edits = compileEdits({ "$.result.data.nope": 1 }, "r");
    const r = patchJson({ result: { data: {} } }, edits);
    assert.equal(r.changed, 0);
    assert.deepEqual(r.changes, []);
    assert.deepEqual(JSON.parse(r.text), { result: { data: {} } });
  });

  test("array index, including negative", () => {
    const edits = compileEdits({ "$[-1].v": "y", "$[0].v": "x" }, "r");
    const r = patchJson([{ v: 1 }, { v: 2 }, { v: 3 }], edits);
    assert.equal(r.changed, 2);
    assert.deepEqual(JSON.parse(r.text), [{ v: "x" }, { v: 2 }, { v: "y" }]);
  });

  test('"$" alone replaces the whole document', () => {
    const edits = compileEdits({ $: { replaced: true } }, "r");
    const r = patchJson({ anything: 1 }, edits);
    assert.equal(r.changed, 1);
    assert.deepEqual(r.changes, [
      { after: { replaced: true }, before: { anything: 1 }, path: "$" },
    ]);
    assert.deepEqual(JSON.parse(r.text), { replaced: true });
  });
});

/* ------------------------- unit: body patching ------------------------ */

describe("unit: patchBody", () => {
  const edits = compileEdits({ "$..codeTabEnabled": false }, "r");

  test("single JSON document", () => {
    const r = patchBody('{"result":{"data":{"codeTabEnabled":true}}}', edits);
    assert.ok(r);
    assert.equal(r.changed, 1);
    assert.deepEqual(JSON.parse(r.text), { result: { data: { codeTabEnabled: false } } });
  });

  test("JSONL stream: each line patched independently", () => {
    const body = '{"result":{"data":{"codeTabEnabled":true}}}\n{"result":{"data":{"name":"x"}}}\n';
    const r = patchBody(body, edits);
    assert.ok(r);
    assert.equal(r.changed, 1);
    assert.deepEqual(r.changes, [{ after: false, before: true, path: "$..codeTabEnabled" }]);
    const lines = r.text.split("\n");
    assert.deepEqual(JSON.parse(lines[0]!), { result: { data: { codeTabEnabled: false } } });
    assert.deepEqual(JSON.parse(lines[1]!), { result: { data: { name: "x" } } });
    assert.equal(lines[2], "");
  });

  test("non-JSON body returns null (caller passes through)", () => {
    assert.equal(patchBody("<html>not json</html>", edits), null);
    assert.equal(patchBody("", edits), null);
  });
});

/* ------------------------- unit: config validation --------------------- */

describe("unit: modify config validation", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "fp-mod-cfg-"));
  const write = (rules: unknown): string => {
    const p = path.join(dir, `c-${Math.random().toString(36).slice(2)}.json`);
    fs.writeFileSync(p, JSON.stringify({ rules }));
    return p;
  };

  test("modify action compiles edits and keeps raw set", () => {
    const cfg = loadConfig(
      write({
        r: {
          action: { set: { "$..codeTabEnabled": false }, type: "modify" },
          path: "https://h.test/**",
        },
      }),
    );
    const a = cfg.rules[0]!.action;
    assert.equal(a.type, "modify");
    if (a.type !== "modify") {
      return;
    }
    assert.equal(a.edits.length, 1);
    assert.deepEqual(a.edits[0]!.segments, [
      { kind: "descendant", sel: { kind: "child", name: "codeTabEnabled" } },
    ]);
    assert.deepEqual(a.set, { "$..codeTabEnabled": false });
  });

  test("shorthand {modify: {...}} (with passthrough knobs)", () => {
    const cfg = loadConfig(
      write({
        r: {
          action: { latency_ms: 100, modify: { "$.a.b": 1 } },
          path: "https://h.test/**",
        },
      }),
    );
    const a = cfg.rules[0]!.action;
    assert.equal(a.type, "modify");
    if (a.type !== "modify") {
      return;
    }
    assert.equal(a.latency_ms, 100);
    assert.deepEqual(a.edits[0]!.segments, [
      { kind: "child", name: "a" },
      { kind: "child", name: "b" },
    ]);
  });

  test("modify usable as a sequence step", () => {
    const cfg = loadConfig(
      write({
        r: {
          path: "https://h.test/**",
          sequence: [{ type: "passthrough" }, { set: { "$.a.b": false }, type: "modify" }],
        },
      }),
    );
    const a = cfg.rules[0]!.action;
    assert.equal(a.type, "sequence");
    if (a.type !== "sequence") {
      return;
    }
    assert.equal(a.steps[1]!.type, "modify");
  });

  test('rule-level "log" compiles to a boolean, rejects non-boolean', () => {
    const cfg = loadConfig(
      write({ r: { action: { status: 200 }, log: true, path: "https://h.test/**" } }),
    );
    assert.equal(cfg.rules[0]!.log, true);
    const cfgDefault = loadConfig(
      write({ r: { action: { status: 200 }, path: "https://h.test/**" } }),
    );
    assert.equal(cfgDefault.rules[0]!.log, false);
    assert.throws(
      () =>
        loadConfig(
          write({ r: { action: { status: 200 }, log: "yes", path: "https://h.test/**" } }),
        ),
      /"log" must be a boolean/,
    );
  });

  test("rejects bad set / bad path", () => {
    assert.throws(
      () =>
        loadConfig(
          write({ r: { action: { set: ["nope"], type: "modify" }, path: "https://h.test/**" } }),
        ),
      /"set" must be an object/,
    );
    assert.throws(
      () =>
        loadConfig(
          write({ r: { action: { set: {}, type: "modify" }, path: "https://h.test/**" } }),
        ),
      /non-empty object/,
    );
    assert.throws(
      () =>
        loadConfig(
          write({
            r: { action: { set: { "a.b": 1 }, type: "modify" }, path: "https://h.test/**" },
          }),
        ),
      /must start with "\$"/,
    );
    assert.throws(
      () =>
        loadConfig(
          write({
            r: { action: { set: { "$[0:2]": 1 }, type: "modify" }, path: "https://h.test/**" },
          }),
        ),
      /slices/,
    );
  });
});

/* ------------------------------- e2e ------------------------------------ */

describe("e2e: modify action patches real responses", () => {
  const caDir = fs.mkdtempSync(path.join(os.tmpdir(), "fp-ca-mod-"));
  const logFile = path.join(caDir, "mocknet.log"); // default request log (<ca-dir>/mocknet.log)
  let cfgPath: string;
  let proxy: ProxyHandle;
  let proxyPort: number;
  let upHttp: http.Server;
  let upPort: number;

  const readLog = (): string => (fs.existsSync(logFile) ? fs.readFileSync(logFile, "utf8") : "");

  interface FullResp {
    body: string;
    headers: http.IncomingHttpHeaders;
    status: number | undefined;
  }
  const reqFull = (p: string): Promise<FullResp> =>
    new Promise((resolve, reject) => {
      const r = http.request(
        {
          headers: { host: `example.test:${upPort}` },
          host: "127.0.0.1",
          path: p,
          port: proxyPort,
        },
        (res) => {
          let d = "";
          res.on("data", (c: Buffer) => (d += c.toString()));
          res.on("end", () => resolve({ body: d, headers: res.headers, status: res.statusCode }));
        },
      );
      r.on("error", reject);
      r.end();
    });

  const opts = (p: string): RequestOptions => ({
    headers: { host: `example.test:${upPort}` },
    host: "127.0.0.1",
    path: p,
    port: proxyPort,
  });

  before(async () => {
    upPort = await freePort();
    proxyPort = await freePort();

    const settings = JSON.stringify({ result: { data: { codeTabEnabled: true, org: "acme" } } });
    upHttp = http.createServer((rq, rs) => {
      switch (rq.url) {
        case "/api/settings":
          rs.writeHead(200, { "content-type": "application/json" });
          rs.end(settings);
          return;
        case "/api/batch":
          // tRPC batch: one array, settings.get + another procedure
          rs.writeHead(200, { "content-type": "application/json" });
          rs.end(
            JSON.stringify([
              { result: { data: { codeTabEnabled: true, org: "acme" } } },
              { result: { data: { user: "bob" } } },
            ]),
          );
          return;
        case "/api/stream":
          // httpBatchStreamLink: one JSON object per line
          rs.writeHead(200, { "content-type": "application/json" });
          rs.end(
            '{"result":{"data":{"codeTabEnabled":true}}}\n{"result":{"data":{"user":"bob"}}}\n',
          );
          return;
        case "/api/gzip":
          rs.writeHead(200, {
            "content-encoding": "gzip",
            "content-type": "application/json",
          });
          rs.end(zlib.gzipSync(Buffer.from(settings)));
          return;
        case "/api/log-plain":
          rs.writeHead(200, { "content-type": "application/json" });
          rs.end(settings);
          return;
        case "/api/log-gzip":
          rs.writeHead(200, {
            "content-encoding": "gzip",
            "content-type": "application/json",
          });
          rs.end(zlib.gzipSync(Buffer.from(settings)));
          return;
        case "/api/log-bogus":
          // an encoding mocknet does not decode: body must pass through raw
          rs.writeHead(200, {
            "content-encoding": "x-bogus",
            "content-type": "application/json",
          });
          rs.end(settings);
          return;
        case "/api/log-zstd":
          // what Cloudflare actually serves to Chromium (accept-encoding zstd)
          rs.writeHead(200, {
            "content-encoding": "zstd",
            "content-type": "application/json",
          });
          rs.end(zlib.zstdCompressSync(Buffer.from(settings)));
          return;
        case "/api/other":
          rs.writeHead(200, { "content-type": "application/json" });
          rs.end(JSON.stringify({ result: { data: { name: "x" } } }));
          return;
        case "/api/text":
          rs.writeHead(200, { "content-type": "text/plain" });
          rs.end("hello, not json");
          return;
        default:
          rs.writeHead(200, { "content-type": "text/plain" });
          rs.end("HTTP-OK");
      }
    });
    await listen(upHttp, upPort, "127.0.0.1");

    cfgPath = path.join(caDir, "faults.json");
    fs.writeFileSync(
      cfgPath,
      JSON.stringify(
        {
          rules: {
            "flip-batch": {
              action: { set: { "$[*].result.data.codeTabEnabled": false }, type: "modify" },
              path: `http://example.test:${upPort}/api/batch`,
            },
            "flip-gzip": {
              // shorthand form + knobs
              action: { latency_ms: 0, modify: { "$.result.data.codeTabEnabled": false } },
              path: `http://example.test:${upPort}/api/gzip`,
            },
            "flip-log-bogus": {
              action: { set: { "$..codeTabEnabled": false }, type: "modify" },
              log: true,
              path: `http://example.test:${upPort}/api/log-bogus`,
            },
            "flip-log-gzip": {
              action: { set: { "$.result.data.codeTabEnabled": false }, type: "modify" },
              log: true,
              path: `http://example.test:${upPort}/api/log-gzip`,
            },
            "flip-log-plain": {
              action: { set: { "$..codeTabEnabled": false }, type: "modify" },
              log: true,
              path: `http://example.test:${upPort}/api/log-plain`,
            },
            "flip-log-zstd": {
              action: { set: { "$..codeTabEnabled": false }, type: "modify" },
              log: true,
              path: `http://example.test:${upPort}/api/log-zstd`,
            },
            "flip-missing-leaf": {
              action: { set: { "$.result.data.codeTabEnabled": false }, type: "modify" },
              path: `http://example.test:${upPort}/api/other`,
            },
            "flip-settings": {
              action: { set: { "$.result.data.codeTabEnabled": false }, type: "modify" },
              path: `http://example.test:${upPort}/api/settings`,
            },
            "flip-stream": {
              action: { set: { "$..codeTabEnabled": false }, type: "modify" },
              path: `http://example.test:${upPort}/api/stream`,
            },
            "flip-text": {
              action: { set: { "$..codeTabEnabled": false }, type: "modify" },
              path: `http://example.test:${upPort}/api/text`,
            },
          },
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

  test("dry-run exits 0 with modify rules", async () => {
    const { code, out } = await runCli(["run", "-c", cfgPath, "--dry-run"]);
    assert.equal(code, 0, out);
  });

  test("single JSON doc: field flipped, siblings intact, headers fixed", async () => {
    const r = await reqFull("/api/settings");
    assert.equal(r.status, 200, JSON.stringify(r));
    assert.deepEqual(JSON.parse(r.body), {
      result: { data: { codeTabEnabled: false, org: "acme" } },
    });
    assert.equal(r.headers["x-mocknet-modified"], "1");
    assert.equal(Number(r.headers["content-length"]), Buffer.byteLength(r.body));
  });

  test("tRPC batch array: wildcard hits only items that have the field", async () => {
    const r = await reqFull("/api/batch");
    assert.equal(r.status, 200);
    assert.deepEqual(JSON.parse(r.body), [
      { result: { data: { codeTabEnabled: false, org: "acme" } } },
      { result: { data: { user: "bob" } } }, // untouched, no field injected
    ]);
    assert.equal(r.headers["x-mocknet-modified"], "1");
  });

  test("JSONL stream (httpBatchStreamLink): each line patched", async () => {
    const r = await reqFull("/api/stream");
    assert.equal(r.status, 200);
    const lines = r.body.split("\n");
    assert.deepEqual(JSON.parse(lines[0]!), { result: { data: { codeTabEnabled: false } } });
    assert.deepEqual(JSON.parse(lines[1]!), { result: { data: { user: "bob" } } });
    assert.equal(r.headers["x-mocknet-modified"], "1");
  });

  test("gzip body is decoded, patched, sent identity with correct length", async () => {
    const r = await reqFull("/api/gzip");
    assert.equal(r.status, 200);
    assert.equal(r.headers["content-encoding"], undefined);
    assert.deepEqual(JSON.parse(r.body), {
      result: { data: { codeTabEnabled: false, org: "acme" } },
    });
    assert.equal(Number(r.headers["content-length"]), Buffer.byteLength(r.body));
  });

  test("leaf that does not exist: body unchanged, still 200", async () => {
    const r = await reqFull("/api/other");
    assert.equal(r.status, 200);
    assert.deepEqual(JSON.parse(r.body), { result: { data: { name: "x" } } });
    assert.equal(r.headers["x-mocknet-modified"], "0");
  });

  test("non-JSON body passes through byte-for-byte", async () => {
    const r = await reqFull("/api/text");
    assert.equal(r.status, 200);
    assert.equal(r.body, "hello, not json");
    assert.equal(r.headers["x-mocknet-modified"], undefined);
  });

  test("no rule match: untouched passthrough", async () => {
    const r = await httpRequest(opts("/health"));
    assert.equal(r.status, 200);
    assert.equal(r.body, "HTTP-OK");
  });

  test("rules without log:true emit no [log] detail lines", async () => {
    await sleep(300);
    assert.ok(!/\[log\]/.test(readLog()), readLog());
  });

  test("log:true dumps upstream encoding + before -> after diff to the request log", async () => {
    const r = await reqFull("/api/log-plain");
    assert.equal(r.status, 200);
    assert.deepEqual(JSON.parse(r.body), {
      result: { data: { codeTabEnabled: false, org: "acme" } },
    });
    await sleep(300);
    const l = readLog();
    assert.match(l, /modify\[log\]: request accept-encoding: /, l);
    assert.match(
      l,
      /modify\[log\]: upstream 200 content-encoding=identity content-length=\S+ decoded=n\/a body=\d+B/,
      l,
    );
    assert.match(l, /modify\[log\]: diff \$\.\.codeTabEnabled: true -> false/, l);
  });

  test("log:true on a gzipped response reports decoded=true and the diff", async () => {
    const r = await reqFull("/api/log-gzip");
    assert.equal(r.status, 200);
    assert.equal(r.headers["content-encoding"], undefined);
    assert.deepEqual(JSON.parse(r.body), {
      result: { data: { codeTabEnabled: false, org: "acme" } },
    });
    await sleep(300);
    const l = readLog();
    assert.match(l, /modify\[log\]: upstream 200 content-encoding=gzip \S+ decoded=true/, l);
    assert.match(l, /modify\[log\]: diff \$\.result\.data\.codeTabEnabled: true -> false/, l);
  });

  test("log:true on a zstd response (Cloudflare/Chromium): decoded=true, diff applied", async () => {
    const r = await reqFull("/api/log-zstd");
    assert.equal(r.status, 200);
    assert.equal(r.headers["content-encoding"], undefined); // sent back identity-encoded
    assert.deepEqual(JSON.parse(r.body), {
      result: { data: { codeTabEnabled: false, org: "acme" } },
    });
    assert.equal(r.headers["x-mocknet-modified"], "1");
    assert.equal(Number(r.headers["content-length"]), Buffer.byteLength(r.body));
    await sleep(300);
    const l = readLog();
    assert.match(l, /modify\[log\]: upstream 200 content-encoding=zstd \S+ decoded=true/, l);
    assert.match(l, /modify\[log\]: diff \$\.\.codeTabEnabled: true -> false/, l);
  });

  test("log:true reports an unsupported content-encoding, body passed through raw", async () => {
    const r = await reqFull("/api/log-bogus");
    assert.equal(r.status, 200);
    assert.equal(r.headers["content-encoding"], "x-bogus");
    // untouched: still encoded, still the original value
    assert.deepEqual(JSON.parse(r.body), {
      result: { data: { codeTabEnabled: true, org: "acme" } },
    });
    await sleep(300);
    const l = readLog();
    assert.match(l, /modify: body is not JSON \(or undecodable\), passed through unchanged/, l);
    assert.match(l, /modify\[log\]: upstream 200 content-encoding=x-bogus \S+ decoded=false/, l);
    assert.match(
      l,
      /modify\[log\]: content-encoding="x-bogus" decoded=false \(unsupported encoding\) first-bytes=/,
      l,
    );
  });
});

// small variant of reqP returning headers too (kept local to avoid touching helpers)
function httpRequest(opts: RequestOptions): Promise<{ body: string; status: number | undefined }> {
  return new Promise((resolve, reject) => {
    const r = http.request(opts, (res) => {
      let d = "";
      res.on("data", (c: Buffer) => (d += c.toString()));
      res.on("end", () => resolve({ body: d, status: res.statusCode }));
    });
    r.on("error", reject);
    r.end();
  });
}
