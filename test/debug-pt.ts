// fallow-ignore-file unused-file
import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");

function cleanEnv(): NodeJS.ProcessEnv {
  const env = { ...process.env };
  for (const k of Object.keys(env)) {
    if (/proxy/i.test(k)) {
      delete env[k];
    }
  }
  return env;
}
const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

(async () => {
  // upstream
  const up = http.createServer((q, r) => {
    r.writeHead(200);
    r.end("HTTP-OK " + q.method + " " + q.url);
  });
  await new Promise<void>((r) => up.listen(8080, "127.0.0.2", r));
  console.log("upstream up");

  fs.writeFileSync(
    "/tmp/e2e-cfg.json",
    JSON.stringify(
      {
        rules: [
          {
            action: { json: { error: "x" }, status: 500, type: "respond" },
            name: "api-500",
            path: "http://example.test:8080/api/**/*",
          },
        ],
        upstream: { "example.test": "127.0.0.2" },
      },
      null,
      2,
    ),
  );

  const proxy = spawn(
    "node",
    [
      path.join(root, "src/index.ts"),
      "run",
      "-c",
      "/tmp/e2e-cfg.json",
      "--no-hijack",
      "--listen",
      "9999",
      "--ca-dir",
      "/tmp/fp-ca2",
    ],
    { env: cleanEnv(), stdio: ["pipe", "pipe", "pipe"] },
  );
  proxy.stdout.on("data", (d: Buffer) => console.log("[P]", String(d).trim()));
  proxy.stderr.on("data", (d: Buffer) => console.log("[P!]", String(d).trim()));
  proxy.on("exit", (c) => console.log("[P] exited", c));
  await sleep(800);

  await new Promise<void>((resolve) => {
    const req = http.request(
      { headers: { host: "example.test:8080" }, host: "127.0.0.1", path: "/ok", port: 9999 },
      (res) => {
        let d = "";
        res.on("data", (c: Buffer) => (d += c.toString()));
        res.on("end", () => {
          console.log("CLIENT passthrough:", res.statusCode, d);
          resolve();
        });
        res.on("error", (e) => {
          console.log("res err", e.message);
          resolve();
        });
        res.on("aborted", () => {
          console.log("res aborted");
          resolve();
        });
      },
    );
    req.on("error", (e) => {
      console.log("CLIENT err:", e.message);
      resolve();
    });
    req.end();
  });
  await sleep(500);
  proxy.kill();
  up.close();
  process.exit(0);
})().catch((e: unknown) => {
  console.error("FATAL", e);
  process.exit(1);
});
