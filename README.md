# mocknet

System-level HTTP fault-injection proxy: simulate server errors, timeouts and
unreachable hosts for **any app on your machine**, driven by a JSON rules file.
Certificates generated in pure JS, no native dependencies.

Requires **Node >= 24.11** for the published package. Running from source
needs only Node >= 22.18: type stripping is native, no compile step.

## How it works (hijack mode)

1. Reads the hostnames targeted by your rules.
2. Resolves their real IPs (`dns.resolve4`, bypasses `/etc/hosts`).
3. Adds `127.0.0.1 <host>` lines to `/etc/hosts` between markers (needs `sudo`).
4. Listens on `127.0.0.1:80` and `:443`. HTTPS is MITM-ed: SNI reveals the
   target host, and the connection is re-signed with a local CA
   (`~/.mocknet/ca.crt`).
5. Each request is matched against the rules. First match wins; no match =
   untouched passthrough to the real server.
6. On Ctrl-C (SIGINT/SIGTERM) the `/etc/hosts` block is removed.

Because the hostname is hijacked at the OS level, apps that hardcode URLs and
ignore proxy settings are affected too.

## Quick start

After `npm install -g mocknet` (see [Install](#install)):

```bash
mocknet init -o faults.json   # write a sample config
mocknet cert                   # where the CA is + how to trust it
sudo security add-trusted-cert -d -r trustRoot \
     -k /Library/Keychains/System.keychain ~/.mocknet/ca.crt   # macOS, once
sudo mocknet run -c faults.json
```

Then use the app you want to test normally. Every request to a targeted host
passes through your rules. `mocknet restore` cleans `/etc/hosts` if anything
ever goes wrong.

## Commands

```
mocknet run    -c faults.json [--no-hijack] [--listen PORT] [--tls-listen PORT]
                  [--dry-run] [--quiet] [--hosts-file PATH] [--ca-dir PATH]
                  [--profile NAME] [--log-file PATH] [--max-log-size SIZE]
mocknet check  -c faults.json [--profile NAME] <METHOD> <URL>   # which rule matches?
mocknet restore [--hosts-file PATH]             # clean /etc/hosts
mocknet init   [-o faults.json]                # sample config
mocknet cert   [--ca-dir PATH]                 # CA location + trust help
```

- `--dry-run` validates the config and prints the active rules, then exits.
- `--no-hijack --listen 8080` runs an explicit proxy instead:
  `curl -x http://127.0.0.1:8080 https://host/path` (CONNECT is MITM-ed).
- The config file is hot-reloaded on change (poll + `fs.watch`, debounced);
  no restart needed. Edit it via temp-file + `mv` so the proxy never reads a
  half-written file. With profiles, editing `activeProfile` is the switch.
- The terminal shows only config/lifecycle logs: startup, active rules,
  reloads, listening ports, warnings. Per-request lines (`-- no match`,
  `-> MATCH`, action details, `rewrite`, `CONNECT`) go to the request log
  file — see "Logging" below.

## Config format

Config files may be `.json` **or `.jsonc`** (comments and trailing commas are
stripped before parsing). `mocknet.schema.json` (referenced via `$schema`)
provides editor validation/autocomplete for both forms.

`rules` is an object mapping a **rule name** to a rule (a legacy array of
rules also works, with optional `name` fields). On top of that, `profiles`
map a **profile name** to an ordered list of rule names, and
`activeProfile` selects which profile is live:

```jsonc
{
  // Editor validation/autocomplete via the shipped schema (this is what
  // `mocknet init` writes; path relative to the config file):
  "$schema": "./mocknet.schema.json",

  // optional: pin the real IP (and port) for a hostname; also lets you
  // target hosts that don't really exist. Keys are TARGET hosts, i.e.
  // after any rewrite below.
  "upstream": { "example.test": "10.0.0.5", "other.test": "127.0.0.1:9000" },

  // optional: transparent host rewrite. Every request to an original host
  // is forwarded to its target — SNI and Host header rewritten, path
  // preserved — in EVERY profile (even rule-less ones). Rules still match
  // against the ORIGINAL url, so rules scoped to the original host never
  // affect direct traffic to the target. Rewrite keys are hijacked in
  // /etc/hosts like rule hosts. The target may carry a port.
  "rewrite": { "local-app.example.test": "app.example.test" },

  "rules": {
    "api-500": {
      "path": ["http://www.someserver.com/api/**/*"],
      "action": { "type": "respond", "status": 500, "json": { "error": "injected" } },
    },
    "google-put-post": {
      "path": ["http://www.google.com/**/*", "http://www.google.fr/**/*"],
      "method": ["PUT", "POST"],
      "action": { "status": 503, "retry_after": 30 },
    },
    "unreachable": {
      "path": "https://www.foobar.fr/**/*",
      "method": "GET",
      "action": { "type": "fail", "mode": "timeout", "timeout_ms": 30000 },
    },
    "slow-cdn": {
      "path": "https://cdn.example.net/**/*",
      "action": {
        "type": "passthrough",
        // named network profile, or custom knobs:
        // { "throttle": { "latency_ms": 2000, "jitter_ms": 500, "bandwidth_kbps": 64 } }
        "throttle": "slow-3g",
        "drop_rate": 0.1, // explicit keys next to "throttle" override the preset
      },
    },
    "flaky-then-ok": {
      "path": "https://api.example.org/v2/payments",
      "method": "POST",
      "sequence": [
        { "type": "fail", "mode": "timeout" },
        { "status": 503, "retry_after": 1 },
        { "type": "passthrough" },
      ],
    },
  },

  // A profile = ordered list of rule names ("*" = every rule, in definition
  // order; [] = no rules, i.e. pure passthrough). Within a profile, rules
  // are evaluated in list order; first match wins.
  "profiles": {
    "api-errors": { "rules": ["api-500", "flaky-then-ok"] },
    "offline": { "rules": ["unreachable"] },
    "everything": { "rules": "*" },
    "online": { "rules": [] },
  },

  // Switching profiles = editing this one field. The running proxy
  // hot-reloads the file (see below). Write via temp-file + rename so the
  // proxy never parses a half-written file.
  "activeProfile": "online",
}
```

### Profiles and live switching

- The running proxy watches the config file (stat polling **and**
  `fs.watch` on its directory, debounced 150 ms) and swaps the active rules
  in memory on every change — no restart, no re-hijack. Switching applies
  from the next HTTP request on, even on existing keep-alive connections.
- An invalid file (bad JSON, unknown rule name in a profile, missing
  `activeProfile`, ...) is rejected with a warning and the **previous**
  config stays active.
- `/etc/hosts` hijack entries are computed from the hosts of **all rules of
  all profiles** plus every `rewrite` key at startup, so any profile can be
  activated without restarting the proxy. Keep the targeted host the same
  across profiles.

### Host rewrite

`"rewrite": { "original.host": "target.host[:port]" }` makes the proxy
transparently forward every request to `original.host` to `target.host` —
SNI and `Host` header rewritten, path preserved. This applies in **every**
profile, including rule-less ones, which makes it ideal for pointing a dev
build at a fake hostname while still reaching the real server. Rules match
against the **original** URL, so scoping rules to `original.host` never
affects direct traffic to `target.host`. `upstream` pins are keyed by the
**target** host. Rewrite keys are hijacked in `/etc/hosts` just like rule
hosts.

- `mocknet check -c faults.json [--profile NAME] <METHOD> <URL>` shows
  which rule fires — use `--profile` to try another profile without editing
  the file. `run --profile NAME` does the same as a one-shot override.
- With no `profiles`/`activeProfile` at all, every rule is active in
  definition order (same as the legacy array format).

### Testing one app without touching the rest of the machine

Hijack mode redirects **every** app on the machine. To affect only the app
under test, run the explicit proxy instead and point just that app at it:

```bash
mocknet run -c faults.json --no-hijack --listen 8080 --tls-listen 8443
# in the test app: proxy URL http://127.0.0.1:8080 (trust ~/.mocknet/ca.crt once)
# prod app keeps its direct connection; /etc/hosts is never edited
```

The [config format](#config-format) section above shows a full example:
rewrite + rules + profiles + `activeProfile` as a test matrix.

### Logging

Two channels, so the terminal stays readable:

- **Terminal (stderr/stdout)**: config and lifecycle only — rules loaded,
  rewrites configured, hot reloads (`reloaded config ...`), listening ports,
  `/etc/hosts` hijack, warnings and errors. `--quiet` silences the stderr part.
- **Request log (file)**: every per-request line — `-- no match`,
  `-> MATCH rule-name METHOD url`, sequence steps, `responded`, `failing`,
  `passthrough: ...`, `rewrite a -> b`, `CONNECT ...`.

```
mocknet run -c faults.json --log-file /tmp/fp-requests.log --max-log-size 5M
```

- Default destination: `<ca-dir>/mocknet.log` (i.e. `~/.mocknet/mocknet.log`
  unless `--ca-dir` moves it).
- `--log-file -` sends request logs to stderr instead (the old all-on-terminal
  behavior); `--log-file off` disables them entirely.
- The file is size-capped: when it reaches `--max-log-size` (default `10M`;
  accepts `512K`, `10M`, `1G` or raw bytes), it is rotated to `<file>.1`
  (one previous generation kept, so disk use stays under ~2x the cap) and a
  fresh file is started. A rotation notice is printed on the terminal.
- Watch it live with `tail -f ~/.mocknet/mocknet.log`.

### Matching

- `path`: string or array. Glob where `**` crosses segments and `*` stays in
  one (`http://h/api/**/*` matches `/api/x`, `/api/v1/users`; `/a/**/b` also
  matches `/a/b`). Prefix `~` for a raw regex. Missing scheme matches both
  `http://` and `https://`; `*://` matches any scheme.
- `method`: string or array, uppercase.
- `log`: optional boolean (default `false`). Opt-in debug logging: when this
  rule matches, extra `... [log]:` lines go to the request log — for `modify`,
  the upstream response `content-encoding`, whether the body was decoded, and
  the `before -> after` diff applied to each patched property.
- Rules are evaluated in order; **first match wins**.
- `mocknet check -c faults.json POST https://host/path` prints which rule
  would fire.

### Actions

| type          | options                                                                                                    | effect                                                       |
| ------------- | ---------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------ |
| `respond`     | `status` (100-599), `body` or `json`, `headers`, `retry_after`                                             | synthesize an HTTP response, never contact the server        |
| `fail`        | `mode`: `connection_refused`, `timeout` (+ `timeout_ms`, default 30000), `connection_reset`, `dns_failure` | simulate network failure at that layer                       |
| `passthrough` | `throttle` (preset or custom), plus `latency_ms`, `jitter_ms`, `drop_rate` (0-1), `bandwidth_kbps`         | forward for real, with degraded network                      |
| `modify`      | `set` (JSONPath → value), plus the `passthrough` knobs                                                     | forward for real, then patch properties in the JSON response |
| `sequence`    | `steps`: array of the above (also usable as rule-level `sequence` shorthand)                               | cycle through the steps, one per request                     |

Shorthands: `{"status": 503}` is `respond`; `{"unreachable": true}` is
`fail/connection_refused`; `{"modify": {...}}` is `modify`. Unknown keys make
config loading fail with the offending rule number, so typos don't silently
do nothing.

### Throttling (`throttle` on `passthrough` / `modify`)

`throttle` degrades the network of a real (proxied) request. It takes either a
**preset name** (an enum in `mocknet.schema.json`, so editors autocomplete it)
or a **custom object** with any subset of the knobs:

```jsonc
"action": { "type": "passthrough", "throttle": "slow-3g" }
"action": { "type": "passthrough", "throttle": { "latency_ms": 2000, "bandwidth_kbps": 64, "jitter_ms": 500, "drop_rate": 0.1 } }
```

Presets (approximate, download direction; `latency_ms` is the delay added
before the request is forwarded):

| preset    | latency_ms | bandwidth_kbps |
| --------- | ---------- | -------------- |
| `edge`    | 300        | 240            |
| `slow-3g` | 400        | 400            |
| `fast-3g` | 150        | 1600           |
| `4g`      | 40         | 10000          |

A preset is merged into `latency_ms` / `jitter_ms` / `drop_rate` /
`bandwidth_kbps`; an explicit key written next to `throttle` overrides the
preset's value for that key:

```jsonc
"action": { "type": "passthrough", "throttle": "slow-3g", "drop_rate": 0.1 }
```

An unknown preset name or an unknown key in the custom object fails config
loading with the offending rule. `throttle` also works on `modify` and on
`sequence` steps (they are passthrough-based actions).

### Modifying properties in real responses (`modify`)

`modify` proxies the request to the real server like `passthrough`, but buffers
the response and replaces properties inside it — the one thing `respond` can't
do, since a fixed body can't follow the real server. Use it to flip a single
field (e.g. `betaEnabled`) inside an otherwise genuine response:

```jsonc
"disable-beta": {
  "path": "*://api.example.com/v1/account",
  "method": "GET",
  "action": {
    "type": "modify",
    // the field may be nested at any depth in the reply, so target it
    // recursively:
    "set": { "$..betaEnabled": false },
  },
},
```

`set` maps a **JSONPath** to the new value (any JSON value). Keys use a subset of
[RFC 9535](https://www.rfc-editor.org/rfc/rfc9535.html), parsed internally (no
dependency):

- `$.result.data.betaEnabled` — child members (dot shorthand)
- `$['result']["data"]` — bracketed, quoted names
- `$[0].result` / `$[-1]` — array index (negative = from the end)
- `$[*]` / `$.result.*` — wildcard: every element of an array / every value of an object
- `$..betaEnabled` — recursive descent: that member at any depth

Slices (`$[1:3]`) and filters (`$[?(...)]`) are rejected at config load.

Semantics and edge cases:

- Paths are **queries**: only nodes that exist are replaced, and matches are
  counted in the request log — a wildcard can't inject a field into unrelated
  parts of a batched response. (`"$"` alone replaces the whole document.)
- The body is patched when it parses as one JSON document **or** as
  newline-delimited JSON (each line patched independently) — that covers batched
  array replies and streamed JSON lines. Anything else (HTML, images,
  undecodable bodies) is forwarded byte-for-byte unchanged.
- `content-encoding` (gzip/deflate/br/zstd) is decoded before patching and the
  reply is sent identity-encoded with a corrected `content-length`; an
  `x-mocknet-modified: <n>` header reports how many leaves changed.
- Bodies larger than 10 MiB (and `204`/`304`/`HEAD` responses) are never
  buffered — they stream through untouched.
- Request-side knobs (`latency_ms`, `jitter_ms`, `drop_rate`,
  `bandwidth_kbps`) work as in `passthrough` and combine with `set`.
- Add `"log": true` to the rule to see exactly what happened in the request
  log: the request's `accept-encoding`, the upstream `content-encoding` and
  whether it was decoded, and one `diff <jsonpath>: <old> -> <new>` line per
  patched property (capped, values truncated):

  ```jsonc
  "disable-beta": {
    "path": "*://api.example.com/v1/account",
    "log": true,
    "action": { "type": "modify", "set": { "$..betaEnabled": false } },
  },
  ```

## Limitations

- **HTTPS requires the CA to be trusted.** Apps with certificate pinning will
  still fail; that is the expected behavior for a fault-injection test.
- The upstream connection ignores TLS verification by default
  (`--strict-upstream-tls` to enable it) since the tool is for testing.
- Ports other than 80/443 to a hijacked host reach the proxy only if it can
  bind them; in practice target API traffic (80/443).
- Only HTTP/1.x is parsed; HTTP/2/gRPC/WebSocket traffic is not fault-injected
  (it fails the TLS MITM check the same way pinning does).
- Removing the CA trust after testing is up to you
  (`security remove-trusted-cert ~/.mocknet/ca.crt`).

## Tests

Tests use the built-in Node.js test runner (`node --test`), one file per
suite under `test/*.test.ts`:

```bash
pnpm test:e2e                      # e2e suites only (test/*.test.ts, parallel), no root needed
sudo pnpm test                     # everything: test:e2e + test:hijack (concurrently)
                                   # hijack FAILS without root (it edits /etc/hosts)
sudo pnpm test:hijack              # hijack suite only: node --test test/e2e-hijack.ts
node --test test/e2e.test.ts       # a single suite
node --test --test-name-pattern=sequence test/e2e.test.ts   # filter by name
```

- `e2e.test.ts` — HTTP: matching, respond/fail modes, latency, sequence
- `e2e-tls.test.ts` — HTTPS MITM: SNI routing, respond, passthrough, fail
- `e2e-connect.test.ts` — CONNECT explicit-proxy MITM + hosts hijack/restore units
- `e2e-profiles.test.ts` — profiles format: activeProfile, hot reload, --profile
- `e2e-rewrite.test.ts` — host rewrite over TLS MITM + hot reload
- `e2e-logging.test.ts` — split request log: file vs terminal, rotation, legacy `-`

(The e2e suites use `127.0.0.1` with ephemeral ports, so they run anywhere and
in parallel; only `e2e-hijack.ts` needs root and the privileged ports 80/443.)

Type-checking (dev dependencies only, never needed at runtime):

```bash
npm run check    # tsc --noEmit
```

## Install

```bash
npm install -g mocknet     # provides the `mocknet` command
# or run it without installing:
npx mocknet --help
```

Requires Node >= 24.11. Run the proxy itself with `sudo` when using hijack
mode (it edits `/etc/hosts` and binds ports 80/443).

### From source

```bash
git clone git@github.com:cahnory/mocknet.git
cd mocknet && pnpm install
node src/index.ts --help   # Node >= 22.18 runs the TypeScript directly
```
