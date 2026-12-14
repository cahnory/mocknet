#!/usr/bin/env node
/*
 * mocknet — system-level HTTP fault-injection proxy.
 *
 * Mode of operation (hijack mode):
 *   1. Reads target hostnames from the rules file.
 *   2. Resolves their real IPs (dns.resolve4 bypasses /etc/hosts).
 *   3. Adds `127.0.0.1 <host>` entries to /etc/hosts between markers.
 *   4. Listens on 80/443. HTTP requests are handled directly; HTTPS is
 *      MITM-ed (SNI reveals the target host, re-signed with a local CA).
 *   5. Each request is matched against the rules; first match wins.
 *   6. On exit (SIGINT/SIGTERM), the /etc/hosts block is removed.
 *
 * Also usable as a plain explicit proxy (curl -x http://127.0.0.1:8080),
 * including CONNECT + MITM for https, with --no-hijack --listen 8080.
 *
 * Runtime npm dependencies: only jsonc-parser (JSONC config files).
 * Certificates are generated in pure JS. Runs unbuilded: Node >= 22.18 strips
 * the type annotations at load time (native type stripping).
 *
 * Entry point only — no public exports: it runs the CLI when invoked
 * directly (bin). Consumers import the modules they need directly.
 * Implementation is split by layer:
 *   cli.ts      argument parsing + commands (run/check/restore/init/cert)
 *   proxy.ts    HTTP/TLS MITM proxy core, rule dispatch, actions
 *   config.ts   JSONC config loading, validation, rule compilation
 *   match.ts    rule matching (first match wins)
 *   cert.ts     pure-JS X.509 root CA + per-host leaf certificates
 *   hosts.ts    /etc/hosts hijack block
 *   dns.ts      DNS resolution bypassing /etc/hosts
 *   log.ts      lifecycle + per-request logging
 *   version.ts  VERSION, read from package.json (single source of truth)
 */

import fs from "node:fs";
import { pathToFileURL } from "node:url";

import { main } from "./cli.ts";
import { die } from "./log.ts";

const invokedAs = process.argv[1] ? pathToFileURL(fs.realpathSync(process.argv[1])).href : "";
if (import.meta.url === invokedAs) {
  main().catch((e: unknown) => die(e instanceof Error ? e.stack || e.message : String(e)));
}
