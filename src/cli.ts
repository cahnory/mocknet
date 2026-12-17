/*
 * CLI — argument parsing and the run/check/restore/init/cert commands,
 * including hot-reload of the config file while the proxy runs.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { CertAuthority } from "./cert.ts";
import { loadConfig } from "./config.ts";
import type { RawConfig } from "./config.ts";
import { installHostsBlock, restoreHostsFile } from "./hosts.ts";
import {
  configureRequestLog,
  DEFAULT_MAX_LOG_BYTES,
  die,
  fmtSize,
  parseLogSize,
  setVerbose,
  warn,
} from "./log.ts";
import { configHosts, matchRule } from "./match.ts";
import { MockNet } from "./proxy.ts";
import { VERSION } from "./version.ts";

/* ------------------------------------------------------------------ */
/* CLI                                                                 */
/* ------------------------------------------------------------------ */

function help(): void {
  process.stdout.write(
    `
mocknet v${VERSION} — system-level HTTP fault-injection proxy

Usage:
  mocknet run    -c faults.json [--no-hijack] [--listen PORT]
                    [--dry-run] [--quiet] [--hosts-file PATH] [--ca-dir PATH]
                    [--profile NAME] [--log-file PATH] [--max-log-size SIZE]
  mocknet check  -c faults.json [--profile NAME] <METHOD> <URL>
  mocknet restore [--hosts-file PATH]               clean /etc/hosts
  mocknet init   [-o faults.json]                    write a sample config
  mocknet cert   [--ca-dir PATH]                    print CA + install help
  mocknet help | version

Config file: "rules" is an object of name -> rule (or a legacy array), plus
optional "rewrite" (original host -> target host[:port]: every request to an
original host is transparently forwarded to its target — SNI + Host header
rewritten, path preserved — in EVERY profile; rules still match the ORIGINAL
url; "upstream" pins are keyed by the target host), optional "profiles"
(name -> {rules: [rule names, in order, or "*"]}) and "activeProfile".
Editing activeProfile switches profiles live: the running proxy hot-reloads
the file (poll + fs.watch). --profile overrides the active profile for
run/check without editing the file.

Logging: the terminal shows only config/lifecycle logs (startup, active
rules, reloads, listening ports, warnings). Per-request lines (no match,
MATCH + action details, rewrites, CONNECT) go to the request log file:
default <ca-dir>/mocknet.log, override with --log-file PATH ('-' = stderr,
'off' = disabled). The file is size-capped (--max-log-size, default 10M;
accepts 512K, 10M, 1G, or raw bytes) and rotated to <file>.1 when full.

Actions in rules:
  {"type":"respond","status":500,"body":"boom","headers":{},"retry_after":30}
  {"type":"fail","mode":"connection_refused|timeout|connection_reset|dns_failure","timeout_ms":30000}
  {"type":"passthrough","latency_ms":2000,"jitter_ms":500,"drop_rate":0.1,"bandwidth_kbps":64}
  {"type":"passthrough","throttle":"slow-3g"}   preset profile: edge|slow-3g|fast-3g|4g,
                                                or custom {"throttle":{"latency_ms":300,"bandwidth_kbps":500}}
                                                (explicit latency_ms/... keys next to "throttle" override it)
  {"type":"modify","set":{"$..codeTabEnabled":false}}  real response, patched JSON field
  {"type":"sequence","steps":[...]}                    cycles through steps per request

Shorthands: {"status":503} => respond; {"unreachable":true} => fail/connection_refused;
{"modify":{...}} => modify. set keys are JSONPath (RFC 9535 subset): $.a.b, $['a'],
$[0]/$[-1], $[*]/$.*, $..name (slices/filters unsupported).
Add "log": true to a rule to dump extra detail to the request log when it matches
(for modify: response content-encoding, decoded or not, and the before -> after
diff applied to the body).
Rules are evaluated in order; first match wins; no match = untouched passthrough.
`.trim() + "\n",
  );
}

function sampleConfig(): RawConfig {
  return {
    $schema: "./mocknet.schema.json",
    // Optional: pin the real IP[:port] for a hostname (also lets you test
    // fake hosts). Keys are TARGET hosts, i.e. after any rewrite.
    upstream: {},

    // Optional: transparently forward every request to an original host to a
    // target host (SNI + Host header rewritten, path preserved), in EVERY
    // profile. Rules still match against the ORIGINAL url.
    rewrite: {},

    // Named rules. "rules" may also be an array (legacy format, names
    // optional) — the object form is recommended when using profiles.
    rules: {
      "api-500": {
        action: { json: { error: "injected" }, status: 500, type: "respond" },
        path: ["http://www.someserver.com/api/**/*"],
      },
      "flaky-then-ok": {
        method: "POST",
        path: "https://api.example.org/v2/payments",
        sequence: [
          { mode: "timeout", type: "fail" },
          { retry_after: 1, status: 503, type: "respond" },
          { type: "passthrough" },
        ],
      },
      // Forward for real, but flip codeTabEnabled to false inside any JSON
      // response (tRPC batches/streams included, hence "$.." = any depth).
      // Only existing members are replaced; non-JSON bodies pass through.
      "flip-a-field": {
        action: { set: { "$..codeTabEnabled": false }, type: "modify" },
        method: "GET",
        path: "https://api.example.org/**/*",
      },
      "foobar-unreachable": {
        action: { mode: "timeout", timeout_ms: 15000, type: "fail" },
        method: "GET",
        path: "http://www.foobar.fr/**/*",
      },
      "google-put-post-500": {
        action: { status: 500 },
        method: ["PUT", "POST"],
        path: ["http://www.google.com/**/*", "http://www.google.fr/**/*"],
      },
      // Throttle with a named profile (edge|slow-3g|fast-3g|4g) or custom
      // knobs: {throttle: {latency_ms: 2000, jitter_ms: 500, bandwidth_kbps: 64}}
      "slow-cdn": {
        action: { throttle: "slow-3g", type: "passthrough" },
        path: "https://cdn.example.net/**/*",
      },
    },

    // A profile is an ordered list of rule names ("*" = all rules, in
    // definition order). Rules are evaluated in that order; first match wins.
    profiles: {
      "api-errors": { rules: ["api-500", "flaky-then-ok"] },
      everything: { rules: "*" },
      offline: { rules: ["foobar-unreachable"] },
    },

    // Switching profiles = editing this one field; the running proxy
    // hot-reloads the file (write via temp+rename so it never parses a
    // half-written file).
    activeProfile: "everything",
  };
}

interface CliOpts {
  caDir?: string | undefined;
  command: string;
  config?: string | undefined;
  dryRun?: boolean | undefined;
  hostsFile?: string | undefined;
  listen?: number | undefined;
  logFile?: string | undefined;
  maxLogSize?: string | undefined;
  noHijack?: boolean | undefined;
  out?: string | undefined;
  positional: string[];
  profile?: string | undefined;
  strictUpstreamTls?: boolean | undefined;
  tlsListen?: number | undefined;
}

function parseArgs(argv: string[]): CliOpts {
  const opts: CliOpts = { command: "run", positional: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    switch (a) {
      case "run":
      case "check":
      case "restore":
      case "init":
      case "cert":
      case "help":
      case "version":
        opts.command = a;
        break;
      case "-c":
      case "--config":
        opts.config = argv[++i];
        break;
      case "-o":
      case "--out":
        opts.out = argv[++i];
        break;
      case "--listen":
        opts.listen = Number(argv[++i]);
        break;
      case "--tls-listen":
        opts.tlsListen = Number(argv[++i]);
        break;
      case "--hosts-file":
        opts.hostsFile = argv[++i];
        break;
      case "--ca-dir":
        opts.caDir = argv[++i];
        break;
      case "--no-hijack":
        opts.noHijack = true;
        break;
      case "--dry-run":
        opts.dryRun = true;
        break;
      case "--strict-upstream-tls":
        opts.strictUpstreamTls = true;
        break;
      case "--profile":
        opts.profile = argv[++i];
        break;
      case "--log-file":
        opts.logFile = argv[++i];
        break;
      case "--max-log-size":
        opts.maxLogSize = argv[++i];
        break;
      case "-q":
      case "--quiet":
        setVerbose(false);
        break;
      case "-v":
      case "--verbose":
        setVerbose(true);
        break;
      case "-h":
      case "--help":
        opts.command = "help";
        break;
      default:
        if (a.startsWith("-")) {
          die(`unknown option "${a}" (see: mocknet help)`);
        }
        opts.positional.push(a);
    }
  }
  return opts;
}

export async function main(): Promise<void> {
  const opts = parseArgs(process.argv.slice(2));
  const defaultCaDir = path.join(os.homedir(), ".mocknet");

  switch (opts.command) {
    case "help":
      help();
      return;
    case "version":
      process.stdout.write(VERSION + "\n");
      return;

    case "init": {
      const out = opts.out || "faults.json";
      if (fs.existsSync(out)) {
        die(`"${out}" already exists (use -o to pick another name)`);
      }
      fs.writeFileSync(out, JSON.stringify(sampleConfig(), null, 2) + "\n");
      process.stdout.write(
        `wrote sample config to ${out}\nedit it, then: sudo mocknet run -c ${out}\n`,
      );
      return;
    }

    case "cert": {
      const ca = new CertAuthority(opts.caDir || defaultCaDir);
      process.stdout.write(`\nCA certificate: ${path.join(ca.dir, "ca.crt")}\n`);
      process.stdout.write(`\nMake it trusted on macOS (as a *test* CA — remove it when done):\n`);
      process.stdout.write(
        `  sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ${path.join(ca.dir, "ca.crt")}\n`,
      );
      process.stdout.write(
        `\nOr trust it only for curl/tests:\n  curl --cacert ${path.join(ca.dir, "ca.crt")} https://host/...\n\n`,
      );
      return;
    }

    case "restore": {
      const hostsFile = opts.hostsFile || "/etc/hosts";
      if (restoreHostsFile(hostsFile)) {
        process.stdout.write(`cleaned ${hostsFile}\n`);
      } else {
        die(`cannot read ${hostsFile}`);
      }
      return;
    }

    case "check": {
      const [method, url] = opts.positional;
      if (!opts.config) {
        die("check: -c <config> is required");
      }
      if (!method || !url) {
        die("check: usage: mocknet check -c faults.json [--profile NAME] GET http://host/path");
      }
      const cfg = loadConfig(opts.config, opts.profile);
      if (cfg.profile) {
        process.stdout.write(`active profile: ${cfg.profile}\n`);
      }
      const m = matchRule(cfg, method.toUpperCase(), url);
      if (!m) {
        process.stdout.write(`no rule matches ${method.toUpperCase()} ${url}\n`);
      } else {
        process.stdout.write(
          `${m.rule.name} (rule #${m.index + 1}) matches ${method.toUpperCase()} ${url}\n   action: ${JSON.stringify(m.rule.action, null, 2)}\n`,
        );
      }
      return;
    }

    case "run": {
      if (!opts.config) {
        die("run: -c <config> is required (see: mocknet help)");
      }
      const cfg = loadConfig(opts.config, opts.profile);
      if (cfg.profile) {
        process.stdout.write(`active profile: ${cfg.profile}\n`);
      }
      process.stdout.write(
        `mocknet v${VERSION}: ${cfg.rules.length} rule(s) loaded from ${opts.config}\n`,
      );
      const rw = Object.entries(cfg.rewrite);
      if (rw.length) {
        process.stdout.write(`rewrite: ${rw.map(([a, b]) => `${a} -> ${b}`).join(", ")}\n`);
      }
      for (let i = 0; i < cfg.rules.length; i++) {
        const r = cfg.rules[i]!;
        process.stdout.write(
          `  ${String(i + 1).padStart(2)}. ${r.name}  ${JSON.stringify(r.paths)}` +
            (r.methods ? ` [${r.methods.join(",")}]` : "") +
            `\n`,
        );
      }
      if (opts.dryRun) {
        process.stdout.write("config OK (dry run)\n");
        return;
      }

      const hostsFile = opts.hostsFile || "/etc/hosts";
      const caDir = opts.caDir || defaultCaDir;
      // request ("query") log destination: file by default, `-` = stderr,
      // `off` = disabled. Size-capped, rotated to `<file>.1`.
      const reqLogMax = opts.maxLogSize ? parseLogSize(opts.maxLogSize) : DEFAULT_MAX_LOG_BYTES;
      const reqLogFile =
        opts.logFile === undefined
          ? path.join(caDir, "mocknet.log")
          : opts.logFile === "-"
            ? "-"
            : /^(off|none)$/i.test(opts.logFile)
              ? null
              : path.resolve(opts.logFile);
      configureRequestLog(reqLogFile, reqLogMax);
      if (reqLogFile === "-") {
        process.stdout.write("request log: stderr (legacy mode)\n");
      } else if (reqLogFile) {
        process.stdout.write(
          `request log: ${reqLogFile} (max ${fmtSize(reqLogMax)}, rotated to ${reqLogFile}.1)\n`,
        );
      } else {
        process.stdout.write("request log: disabled\n");
      }
      const hijack = !opts.noHijack && !opts.listen;
      let targets = configHosts(cfg);

      if (hijack && process.getuid && process.getuid() !== 0) {
        warn("not running as root: cannot edit /etc/hosts or bind ports 80/443.");
        warn(
          "continuing WITHOUT hijack on 8080/8443 (use `sudo mocknet run -c " +
            opts.config +
            "` for system-wide).",
        );
      }

      const ports: [number, number | null] = opts.listen
        ? [opts.listen, opts.tlsListen || null]
        : hijack && (!process.getuid || process.getuid() === 0)
          ? [80, 443]
          : [8080, 8443];
      const proxy = new MockNet(cfg, {
        caDir,
        hijack: hijack && (!process.getuid || process.getuid() === 0),
        hostsFile,
        ports,
        strictUpstreamTls: opts.strictUpstreamTls,
      });
      await proxy.start();

      const doRestore = (): void => {
        if (proxy.cleanupDone) {
          return;
        }
        proxy.cleanupDone = true;
        if (proxy.opts.hijack) {
          try {
            restoreHostsFile(hostsFile);
            process.stdout.write("\nrestored /etc/hosts\n");
          } catch (e) {
            warn(`failed to restore ${hostsFile}: ${(e as Error).message}`);
          }
        }
        process.exit(0);
      };
      process.on("SIGINT", doRestore);
      process.on("SIGTERM", doRestore);

      if (proxy.opts.hijack && targets.length) {
        try {
          installHostsBlock(targets, hostsFile);
          process.stdout.write(
            `hijacked ${targets.length} host(s) in ${hostsFile}: ${targets.join(", ")}\n`,
          );
        } catch (e) {
          warn(`could not edit ${hostsFile}: ${(e as Error).message}`);
        }
      } else if (!proxy.opts.hijack) {
        process.stdout.write(
          `hijack disabled; use explicit proxy mode, e.g.\n  curl -x http://127.0.0.1:${ports[0]} http://target/path\n`,
        );
      }
      process.stdout.write(`ready. Ctrl-C to stop.\n`);

      // hot reload: poll (watchFile) + fs.watch on the parent directory
      // (survives atomic temp+rename writes). Debounced; an invalid file is
      // rejected and the previous config stays active.
      let reloadTimer: ReturnType<typeof setTimeout> | null = null;
      const reload = (): void => {
        try {
          const fresh = loadConfig(opts.config!, opts.profile);
          proxy.cfg = fresh;
          proxy.resolver.upstream = fresh.upstream;
          proxy.resolver.cache.clear();
          // Keep the /etc/hosts hijack in sync with the reloaded config.
          // allHosts already unions every rule of every profile, so switching
          // activeProfile alone never changes it — but adding/removing rules
          // or rewrite entries does, and those hosts must be (un)hijacked live.
          if (proxy.opts.hijack) {
            const freshTargets = configHosts(fresh);
            const added = freshTargets.filter((h) => !targets.includes(h));
            const removed = targets.filter((h) => !freshTargets.includes(h));
            if (added.length || removed.length) {
              targets = freshTargets;
              try {
                if (freshTargets.length) {
                  installHostsBlock(freshTargets, hostsFile);
                } else {
                  restoreHostsFile(hostsFile);
                }
                const delta = [
                  ...(added.length ? [`+${added.join(",")}`] : []),
                  ...(removed.length ? [`-${removed.join(",")}`] : []),
                ].join(" ");
                process.stdout.write(
                  `[mocknet] hijack updated in ${hostsFile}: ${delta} (${freshTargets.length} host(s): ${freshTargets.join(", ")})\n`,
                );
              } catch (e) {
                warn(`could not update ${hostsFile}: ${(e as Error).message}`);
              }
            }
          }
          process.stdout.write(
            `[mocknet] reloaded config` +
              (fresh.profile
                ? ` (profile "${fresh.profile}", ${fresh.rules.length} rules)`
                : ` (${fresh.rules.length} rules)`) +
              "\n",
          );
        } catch (e) {
          warn(`config reload failed: ${(e as Error).message}`);
        }
      };
      const scheduleReload = (): void => {
        if (reloadTimer) {
          clearTimeout(reloadTimer);
        }
        reloadTimer = setTimeout(reload, 150);
      };
      fs.watchFile(opts.config, { interval: 500 }, scheduleReload);
      try {
        const dir = path.dirname(path.resolve(opts.config));
        const base = path.basename(opts.config);
        fs.watch(dir, (_event, filename) => {
          if (filename === base) {
            scheduleReload();
          }
        });
      } catch {
        /* polling above still active */
      }
      return;
    }
  }
}
