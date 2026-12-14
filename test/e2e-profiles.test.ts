#!/usr/bin/env node
// Tests for the profiles config format: named rules record, profiles as
// ordered rule-name lists, activeProfile switching, hot reload, and
// backward compatibility with the legacy rules array.
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { after, before, describe, test } from "node:test";

import { loadConfig } from "../src/config.ts";
import { matchRule } from "../src/match.ts";
import type { ProxyHandle } from "./helpers.ts";
import { freePort, root, runCli, startProxy, stopProxy, waitForOutput } from "./helpers.ts";

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "fp-profiles-"));
function writeCfg(name: string, cfg: unknown): string {
  const p = path.join(tmp, name);
  fs.writeFileSync(p, JSON.stringify(cfg, null, 2));
  return p;
}

const baseRules = {
  "api-502": {
    action: { status: 502 },
    path: "*://code.example.test/api/v1/**",
  },
  "api-blackhole": {
    action: { mode: "timeout", timeout_ms: 15000, type: "fail" },
    path: "*://code.example.test/api/v1/**",
  },
  "other-500": {
    action: { status: 500 },
    path: "http://other.test/**",
  },
};

describe("loadConfig: profiles", () => {
  const file = writeCfg("profiles.json", {
    activeProfile: "err-502",
    profiles: {
      blackhole: { rules: ["api-blackhole", "other-500"] },
      "err-502": { rules: ["api-502"] },
      everything: { rules: "*" },
      online: { rules: [] },
    },
    rules: baseRules,
  });

  test("activeProfile resolved", () => {
    assert.equal(loadConfig(file).profile, "err-502");
  });

  test("profile selects exactly its rules, in order", () => {
    assert.deepEqual(
      loadConfig(file).rules.map((r) => r.name),
      ["api-502"],
    );
  });

  test("matchRule hits the active rule", () => {
    assert.equal(
      matchRule(loadConfig(file), "POST", "https://code.example.test/api/v1/projects.list")?.rule
        .name,
      "api-502",
    );
  });

  test("inactive rule does not match", () => {
    assert.equal(matchRule(loadConfig(file), "GET", "http://other.test/x"), null);
  });

  test("allHosts unions hosts across ALL profiles", () => {
    assert.equal(
      loadConfig(file).allHosts.slice().sort().join(","),
      "code.example.test,other.test",
    );
  });

  test("empty profile = zero active rules (pure passthrough)", () => {
    const online = loadConfig(file, "online");
    assert.equal(online.rules.length, 0);
    assert.equal(online.profile, "online");
  });

  test("profile order preserved (first match wins)", () => {
    const blackhole = loadConfig(file, "blackhole");
    assert.deepEqual(
      blackhole.rules.map((r) => r.name),
      ["api-blackhole", "other-500"],
    );
    assert.equal(
      matchRule(blackhole, "GET", "https://code.example.test/api/v1/x")?.rule.name,
      "api-blackhole",
    );
  });

  test('"*" expands to all rules in definition order', () => {
    assert.deepEqual(
      loadConfig(file, "everything").rules.map((r) => r.name),
      ["api-502", "api-blackhole", "other-500"],
    );
  });

  test("profile rules may be a single name", () => {
    const single = writeCfg("single.json", {
      activeProfile: "p",
      profiles: { p: { rules: "other-500" } },
      rules: baseRules,
    });
    assert.deepEqual(
      loadConfig(single).rules.map((r) => r.name),
      ["other-500"],
    );
  });
});

describe("loadConfig: errors are thrown, not fatal", () => {
  const err = (name: string, cfg: unknown): string => {
    try {
      loadConfig(writeCfg(name, cfg));
      return "";
    } catch (e) {
      return (e as Error).message;
    }
  };

  test("unknown rule reference rejected", () => {
    assert.match(
      err("e1.json", {
        activeProfile: "p",
        profiles: { p: { rules: ["nope"] } },
        rules: baseRules,
      }),
      /unknown rule "nope"/,
    );
  });

  test("missing activeProfile rejected", () => {
    assert.match(
      err("e2.json", { profiles: { p: { rules: [] } }, rules: baseRules }),
      /"activeProfile" is missing/,
    );
  });

  test("unknown activeProfile rejected", () => {
    assert.match(
      err("e3.json", { activeProfile: "q", profiles: { p: { rules: [] } }, rules: baseRules }),
      /not found in "profiles"/,
    );
  });

  test("activeProfile without profiles rejected", () => {
    assert.match(err("e4.json", { activeProfile: "p", rules: baseRules }), /"profiles" is missing/);
  });

  test("duplicate rule names rejected", () => {
    assert.match(
      err("e5.json", {
        rules: [
          { action: { status: 500 }, name: "a", path: "http://a.test/" },
          { action: { status: 500 }, name: "a", path: "http://b.test/" },
        ],
      }),
      /duplicate rule name/,
    );
  });

  test('profile without "rules" key rejected', () => {
    assert.match(
      err("e6.json", { activeProfile: "p", profiles: { p: {} }, rules: baseRules }),
      /must define "rules"/,
    );
  });

  test("invalid JSON throws (does not exit process)", () => {
    const badJson = path.join(tmp, "bad.json");
    fs.writeFileSync(badJson, '{ "rules": {');
    assert.throws(() => loadConfig(badJson));
  });
});

describe("backward compatibility: legacy rules array", () => {
  const file = writeCfg("legacy.json", {
    rules: [
      { action: { status: 500 }, name: "r1", path: "http://a.test/**" },
      { action: { status: 503 }, path: "http://b.test/**" }, // unnamed -> rule#2
    ],
  });

  test("legacy array loads, unnamed rules get default names", () => {
    const cfg = loadConfig(file);
    assert.equal(cfg.rules.map((r) => r.name).join(","), "r1,rule#2");
    assert.equal(cfg.profile, null);
  });

  test("legacy allHosts", () => {
    assert.equal(loadConfig(file).allHosts.slice().sort().join(","), "a.test,b.test");
  });

  test("profiles can reference legacy array rules by name", () => {
    const withProfiles = writeCfg("legacy-profiles.json", {
      activeProfile: "onlyB",
      profiles: { onlyB: { rules: ["r2"] } },
      rules: [
        { action: { status: 500 }, name: "r1", path: "http://a.test/**" },
        { action: { status: 503 }, name: "r2", path: "http://b.test/**" },
      ],
    });
    const cfg = loadConfig(withProfiles);
    assert.equal(cfg.profile, "onlyB");
    assert.deepEqual(
      cfg.rules.map((r) => r.name),
      ["r2"],
    );
  });
});

describe("hot reload: switching activeProfile via atomic rename", () => {
  const caDir = fs.mkdtempSync(path.join(os.tmpdir(), "fp-ca-prof-"));
  const cfgPath = path.join(caDir, "faults.json");
  const writeAtomic = (cfg: unknown): void => {
    const t = cfgPath + ".tmp";
    fs.writeFileSync(t, JSON.stringify(cfg, null, 2));
    fs.renameSync(t, cfgPath);
  };
  const profilesCfg = (activeProfile: string): unknown => ({
    activeProfile,
    profiles: {
      blackhole: { rules: ["api-blackhole"] },
      "err-502": { rules: ["api-502"] },
      online: { rules: [] },
    },
    rules: baseRules,
  });
  let proxy: ProxyHandle;

  before(async () => {
    writeAtomic(profilesCfg("online"));
    const p1 = await freePort();
    const p2 = await freePort();
    proxy = startProxy([
      "run",
      "-c",
      cfgPath,
      "--no-hijack",
      "--listen",
      String(p1),
      "--tls-listen",
      String(p2),
      "--ca-dir",
      caDir,
    ]);
    await waitForOutput(proxy, /ready\./);
  });

  after(async () => {
    await stopProxy(proxy);
  });

  test("proxy started with initial profile", () => {
    assert.match(proxy.out(), /active profile: online/);
    assert.match(proxy.out(), /ready\./);
  });

  test("activeProfile edit hot-reloaded", async () => {
    const cur = JSON.parse(fs.readFileSync(cfgPath, "utf8")) as { activeProfile: string };
    cur.activeProfile = "blackhole";
    writeAtomic(cur);
    await waitForOutput(proxy, /reloaded config \(profile "blackhole", 1 rules\)/);
  });

  test("invalid config rejected, old config kept, process alive", async () => {
    const t = cfgPath + ".tmp";
    fs.writeFileSync(t, '{ "rules": { broken');
    fs.renameSync(t, cfgPath);
    await waitForOutput(proxy, /config reload failed/);
    assert.equal(proxy.child.exitCode, null);
  });

  test("reload works again after a failed one", async () => {
    writeAtomic(profilesCfg("err-502"));
    await waitForOutput(proxy, /reloaded config \(profile "err-502", 1 rules\)/);
  });
});

describe("JSONC support + example fixture", () => {
  test("jsonc: comments, trailing commas, $schema all OK", () => {
    const jsonc = path.join(tmp, "c.jsonc");
    fs.writeFileSync(
      jsonc,
      `{
    // line comment with a url http://x.test/ that must not break parsing
    "rules": {
      "r1": { "path": "http://a.test/**", "action": { "status": 500 }, }, // trailing comma
      /* block
         comment */
      "r2": { "path": "http://b.test/**", "action": { "unreachable": true } },
    },
    "profiles": { "p": { "rules": ["r2"] } },
    "activeProfile": "p",
    "$schema": "https://schemas.example.test/mocknet.json",
  }`,
    );
    const cfg = loadConfig(jsonc);
    assert.equal(cfg.profile, "p");
    assert.equal(cfg.rules.map((r) => r.name).join(","), "r2");
    assert.equal(cfg.allHosts.join(","), "a.test,b.test");
  });

  // Full-featured JSONC example (rewrite + rules + profiles) as a fixture,
  // so the suite does not depend on any shipped config file.
  const example = path.join(root, "test", "fixtures", "example.jsonc");

  test("example config loads (jsonc with comments) and has the expected profiles", () => {
    const exCfg = loadConfig(example);
    assert.equal(exCfg.profile, "online");
    assert.equal(exCfg.rules.length, 0);
    for (const p of ["online", "err-502", "blackhole", "conflict", "fail-once"]) {
      assert.notEqual(loadConfig(example, p), undefined);
    }
  });

  const srcHost = "local-app.example.test",
    dstHost = "app.example.test";

  test("rewrite entry is parsed and its source host is hijacked", () => {
    const exCfg = loadConfig(example);
    assert.equal(exCfg.rewrite[srcHost], dstHost);
    assert.ok(exCfg.allHosts.includes(srcHost));
  });

  test("blackhole profile matches API calls AND the bare HEAD probe (but not the rewrite target)", () => {
    const bh = loadConfig(example, "blackhole");
    assert.equal(
      matchRule(bh, "POST", `https://${srcHost}/api/v1/sessions.list`)?.rule.name,
      "api-blackhole",
    );
    assert.equal(matchRule(bh, "HEAD", `https://${srcHost}/api/v1`)?.rule.name, "api-blackhole");
    assert.equal(matchRule(bh, "POST", `https://${dstHost}/api/v1/sessions.list`), null);
  });

  test("online profile passes the probe through (no match)", () => {
    assert.equal(
      matchRule(loadConfig(example, "online"), "HEAD", `https://${srcHost}/api/v1`),
      null,
    );
  });

  test("conflict profile fires on POST but not on the HEAD probe", () => {
    const conflict = loadConfig(example, "conflict");
    assert.equal(
      matchRule(conflict, "POST", `https://${srcHost}/api/v1/resources.create`)?.rule.name,
      "api-conflict",
    );
    assert.equal(matchRule(conflict, "HEAD", `https://${srcHost}/api/v1`), null);
  });

  test("fail-once profile is a 2-step sequence", () => {
    const fo = loadConfig(example, "fail-once");
    assert.equal(fo.rules[0]!.action.type, "sequence");
    assert.equal((fo.rules[0]!.action as { steps: unknown[] }).steps.length, 2);
  });
});

describe("check CLI with --profile", () => {
  const file = writeCfg("cli.json", {
    activeProfile: "err-502",
    profiles: {
      blackhole: { rules: ["api-blackhole"] },
      "err-502": { rules: ["api-502"] },
    },
    rules: baseRules,
  });

  test("check uses activeProfile", async () => {
    const { out } = await runCli([
      "check",
      "-c",
      file,
      "HEAD",
      "https://code.example.test/api/v1/sessions.list",
    ]);
    assert.match(out, /active profile: err-502/, out);
    assert.match(out, /api-502/, out);
  });

  test("check --profile overrides without editing file", async () => {
    const { out } = await runCli([
      "check",
      "-c",
      file,
      "--profile",
      "blackhole",
      "HEAD",
      "https://code.example.test/api/v1/sessions.list",
    ]);
    assert.match(out, /active profile: blackhole/, out);
    assert.match(out, /api-blackhole/, out);
  });

  test("run --dry-run --profile validates and prints", async () => {
    const { out } = await runCli(["run", "-c", file, "--profile", "blackhole", "--dry-run"]);
    assert.match(out, /active profile: blackhole/, out);
    assert.match(out, /config OK/, out);
  });
});
