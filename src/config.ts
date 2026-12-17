/*
 * Config — JSONC loading, validation and normalization into compiled rules
 * (path patterns -> RegExp, actions -> typed actions, profiles -> rule list).
 */
import fs from "node:fs";

import { parse as jsoncParse, printParseErrorCode } from "jsonc-parser";
import type { ParseError } from "jsonc-parser";

import { compileEdits } from "./modify.ts";
import type { Edit } from "./modify.ts";

/* ------------------------------------------------------------------ */
/* Config: loading, validation, normalization                           */
/* ------------------------------------------------------------------ */

type FailMode = "connection_refused" | "timeout" | "connection_reset" | "dns_failure";
const FAIL_MODES: FailMode[] = ["connection_refused", "timeout", "connection_reset", "dns_failure"];

// Named network profiles for the "throttle" option of passthrough/modify
// actions. Values are approximate (download direction; latency is the delay
// added before the request is forwarded). The names are duplicated as an
// enum in mocknet.schema.json — test/e2e-throttle.test.ts keeps them in sync.
interface ThrottleKnobs {
  bandwidth_kbps?: number | undefined;
  drop_rate?: number | undefined;
  jitter_ms?: number | undefined;
  latency_ms?: number | undefined;
}
export const THROTTLE_PRESETS: Record<string, ThrottleKnobs> = {
  "4g": { bandwidth_kbps: 10000, latency_ms: 40 },
  edge: { bandwidth_kbps: 240, latency_ms: 300 },
  "fast-3g": { bandwidth_kbps: 1600, latency_ms: 150 },
  "slow-3g": { bandwidth_kbps: 400, latency_ms: 400 },
};

interface RespondAction {
  body: string | undefined;
  headers: Record<string, string>;
  retry_after: number | null;
  status: number;
  type: "respond";
}
interface FailAction {
  mode: FailMode;
  timeout_ms: number | null;
  type: "fail";
}
export interface PassthroughAction {
  bandwidth_kbps: number | null;
  drop_rate: number | null;
  jitter_ms: number;
  latency_ms: number;
  throttle: string | Record<string, unknown> | null; // raw preset name / custom knobs, already merged into the fields above
  type: "passthrough";
}
// Forwards the request for real (same network knobs as passthrough), buffers
// the response and replaces properties inside it when the body is JSON (whole
// document or newline-delimited JSON). `set` maps a JSONPath (RFC 9535
// subset, see modify.ts) to the new value; only existing nodes are replaced.
export interface ModifyAction {
  bandwidth_kbps: number | null;
  drop_rate: number | null;
  edits: Edit[]; // compiled from "set"
  jitter_ms: number;
  latency_ms: number;
  set: Record<string, unknown>; // raw path -> value (for logging / dry-run)
  throttle: string | Record<string, unknown> | null; // raw preset name / custom knobs, already merged into the fields above
  type: "modify";
}
interface SequenceAction {
  steps: StepAction[];
  type: "sequence";
}
export type StepAction = RespondAction | FailAction | PassthroughAction | ModifyAction;
type Action = StepAction | SequenceAction;

export interface Rule {
  action: Action;
  log: boolean; // opt-in: extra debug lines in the request log when this rule matches
  methods: string[] | null;
  name: string;
  paths: string[]; // raw path patterns (for logging / host hijacking)
  regexes: RegExp[];
  seq: number; // sequence cursor
}
export interface Config {
  allHosts: string[]; // hosts referenced by ALL rules of ALL profiles + rewrite keys (for /etc/hosts hijack)
  file: string;
  profile: string | null; // active profile name, null when no profiles are used
  rewrite: Record<string, string>; // original host -> target host[:port], applied to every passthrough
  rules: Rule[]; // active rules only, in profile order (first match wins)
  upstream: Record<string, string>;
}

// Raw (unvalidated) shapes coming from the JSON file.
interface RawRule {
  action?: unknown;
  log?: unknown;
  method?: unknown;
  name?: unknown;
  path?: unknown;
  sequence?: unknown;
}
interface RawProfile {
  rules?: unknown; // string | string[] | "*" — ordered rule names
}
export interface RawConfig {
  $schema?: unknown;
  activeProfile?: unknown;
  profiles?: unknown; // record of profileName -> { rules: [...] }
  rewrite?: unknown; // record of original host -> target host[:port]
  rules?: unknown; // array of rules (legacy) OR record of ruleName -> rule
  upstream?: unknown;
}

// JSONC support via the jsonc-parser package: line/block comments and
// trailing commas are allowed, so configs can live in .jsonc files.
function parseJsonc(text: string, file: string): unknown {
  const errors: ParseError[] = [];
  const value: unknown = jsoncParse(text, errors, { allowTrailingComma: true });
  const first = errors.at(0);
  if (first) {
    const before = text.slice(0, first.offset);
    const line = before.split("\n").length;
    const col = first.offset - before.lastIndexOf("\n");
    throw new Error(
      `config file "${file}" is not valid JSON/JSONC: ${printParseErrorCode(first.error)} at line ${line}, column ${col}`,
    );
  }
  return value;
}

function configError(rule: string, msg: string): string {
  return `rule "${rule}": ${msg}`;
}

function toPos(v: unknown): number | null {
  if (v === undefined || v === null) {
    return null;
  }
  const n = Number(v);
  if (!Number.isFinite(n) || n < 0) {
    throw new Error(`expected a non-negative number, got ${JSON.stringify(v)}`);
  }
  return n;
}
function toRate(v: unknown): number | null {
  const n = toPos(v);
  if (n !== null && n > 1) {
    throw new Error(`expected a number in 0..1, got ${JSON.stringify(v)}`);
  }
  return n;
}

// Resolve the "throttle" option of a passthrough/modify action into knobs:
// either a preset name (see THROTTLE_PRESETS) or a custom object with any
// subset of latency_ms / jitter_ms / drop_rate / bandwidth_kbps.
function resolveThrottle(raw: unknown, rule: string, where: string): ThrottleKnobs {
  if (typeof raw === "string") {
    const preset = THROTTLE_PRESETS[raw];
    if (!preset) {
      throw new Error(
        configError(
          rule,
          `${where}: unknown throttle preset "${raw}" (available: ${Object.keys(THROTTLE_PRESETS).join(", ")})`,
        ),
      );
    }
    return { ...preset };
  }
  if (raw && typeof raw === "object" && !Array.isArray(raw)) {
    const knobs: ThrottleKnobs = {};
    for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
      if (k === "drop_rate") {
        knobs.drop_rate = toRate(v) ?? 0;
      } else if (k === "latency_ms" || k === "jitter_ms" || k === "bandwidth_kbps") {
        knobs[k] = toPos(v) ?? 0;
      } else {
        throw new Error(
          configError(
            rule,
            `${where}: unknown throttle key "${k}" (latency_ms|jitter_ms|drop_rate|bandwidth_kbps)`,
          ),
        );
      }
    }
    return knobs;
  }
  throw new Error(
    configError(
      rule,
      `${where}: "throttle" must be a preset name (${Object.keys(THROTTLE_PRESETS).join("|")}) or an object of knobs`,
    ),
  );
}

// Merge throttle knobs with the explicit top-level action keys: an explicit
// key always wins over the preset/custom value.
function networkKnobs(
  a: Record<string, unknown>,
  t: ThrottleKnobs,
  rule: string,
  where: string,
): { bandwidth_kbps: number | null; drop_rate: number; jitter_ms: number; latency_ms: number } {
  const rawDrop = a.drop_rate !== undefined ? a.drop_rate : t.drop_rate;
  let drop = 0;
  if (rawDrop !== undefined) {
    try {
      drop = toRate(rawDrop) ?? 0;
    } catch (e) {
      throw new Error(configError(rule, `${where}: "drop_rate": ${(e as Error).message}`));
    }
  }
  return {
    bandwidth_kbps:
      a.bandwidth_kbps !== undefined ? toPos(a.bandwidth_kbps) : (t.bandwidth_kbps ?? null),
    drop_rate: drop,
    jitter_ms: a.jitter_ms !== undefined ? toPos(a.jitter_ms) || 0 : (t.jitter_ms ?? 0),
    latency_ms: a.latency_ms !== undefined ? toPos(a.latency_ms) || 0 : (t.latency_ms ?? 0),
  };
}
function toStrArray(v: unknown, what: string): string[] | null {
  if (v === undefined) {
    return null;
  }
  const arr = Array.isArray(v) ? v : [v];
  if (!arr.length || !arr.every((x) => typeof x === "string" && x)) {
    throw new Error(`"${what}" must be a string or non-empty array of strings`);
  }
  return arr as string[];
}

// Compile a path pattern into a RegExp matched against the full URL.
function compilePattern(pattern: string, rule: string): RegExp {
  if (typeof pattern !== "string" || !pattern) {
    throw new Error(
      configError(rule, `"path" must be a non-empty string (got ${JSON.stringify(pattern)})`),
    );
  }
  let p = pattern;
  let anchored = true;
  if (p.startsWith("~")) {
    anchored = false;
    p = p.slice(1);
  } // "~re" = raw regex
  if (p.startsWith("/") && !p.startsWith("/*")) {
    p = "*://" + p.slice(1);
  }
  if (!/^[a-zA-Z*][a-zA-Z0-9+.*-]*:\/\//.test(p)) {
    p = "*://" + p;
  } // tolerate missing scheme
  const scheme = p.slice(0, p.indexOf("://"));
  const rest = p.slice(p.indexOf("://") + 3);
  let re = "";
  if (anchored) {
    re += scheme.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, "[^:]*");
    re += "://";
  }
  // Glob semantics: `**` matches across segments, `*` within one segment.
  // `**/*` == `**`; `a/**/b` also matches `a/b` (zero segments).
  for (let i = 0; i < rest.length; i++) {
    const c = rest[i]!;
    if (c === "*") {
      if (rest[i + 1] === "*") {
        if (rest[i + 2] === "/" && rest[i + 3] === "*") {
          re += ".*";
          i += 3;
        } // '**/*'
        else if (rest[i + 2] === "/") {
          re += "(?:.*/)?";
          i += 2;
        } // '**/'
        else {
          re += ".*";
          i += 1;
        } // '**'
      } else {
        re += "[^/]*";
      }
    } else if (".+?^${}()|[]\\".includes(c)) {
      re += "\\" + c;
    } else {
      re += c;
    }
  }
  try {
    return new RegExp(re);
  } catch (e) {
    throw new Error(configError(rule, `invalid pattern "${pattern}": ${(e as Error).message}`));
  }
}

function normalizeAction(rawAction: unknown, rule: string, where: string): StepAction {
  if (!rawAction || typeof rawAction !== "object") {
    throw new Error(configError(rule, `${where} must be an object`));
  }
  let a = { ...(rawAction as Record<string, unknown>) };
  // Shorthands
  if (a.status !== undefined && a.type === undefined) {
    a = { type: "respond", ...a };
  }
  if (a.unreachable !== undefined && a.type === undefined) {
    a = { type: "fail", ...a, mode: a.mode || "connection_refused" };
  }
  if (a.modify !== undefined && a.type === undefined) {
    // {"modify": {"path": value, ...}, "latency_ms": ...} = passthrough + patch
    a = { type: "modify", ...a, set: a.modify };
  }
  if (a.type === undefined) {
    throw new Error(configError(rule, `${where} is missing "type"`));
  }
  switch (a.type as string) {
    case "respond": {
      const status = Number(a.status);
      if (!Number.isInteger(status) || status < 100 || status > 599) {
        throw new Error(configError(rule, `${where}: "status" must be an integer 100..599`));
      }
      const headers = (
        a.headers && typeof a.headers === "object" && !Array.isArray(a.headers) ? a.headers : {}
      ) as Record<string, string>;
      let body = a.body !== undefined ? String(a.body) : undefined;
      if (a.json !== undefined && a.body !== undefined) {
        throw new Error(configError(rule, `${where}: use either "body" or "json", not both`));
      }
      if (a.json !== undefined) {
        body = JSON.stringify(a.json);
      }
      return {
        body,
        headers: { ...headers },
        retry_after: toPos(a.retry_after),
        status,
        type: "respond",
      };
    }
    case "fail": {
      const mode = String(a.mode || "connection_refused");
      if (!FAIL_MODES.includes(mode as FailMode)) {
        throw new Error(
          configError(rule, `${where}: "mode" must be one of ${FAIL_MODES.join(", ")}`),
        );
      }
      return {
        mode: mode as FailMode,
        timeout_ms: a.timeout_ms === undefined ? 30000 : toPos(a.timeout_ms),
        type: "fail",
      };
    }
    case "passthrough": {
      const t = a.throttle === undefined ? {} : resolveThrottle(a.throttle, rule, where);
      return {
        ...networkKnobs(a, t, rule, where),
        throttle:
          a.throttle === undefined ? null : (a.throttle as string | Record<string, unknown>),
        type: "passthrough",
      };
    }
    case "modify": {
      const set = a.set !== undefined ? a.set : a.modify;
      if (!set || typeof set !== "object" || Array.isArray(set)) {
        throw new Error(
          configError(rule, `${where}: "set" must be an object mapping JSONPath -> value`),
        );
      }
      const setObj = set as Record<string, unknown>;
      const t = a.throttle === undefined ? {} : resolveThrottle(a.throttle, rule, where);
      return {
        ...networkKnobs(a, t, rule, where),
        edits: compileEdits(setObj, rule),
        set: { ...setObj },
        throttle:
          a.throttle === undefined ? null : (a.throttle as string | Record<string, unknown>),
        type: "modify",
      };
    }
    default:
      throw new Error(
        configError(
          rule,
          `${where}: unknown action type "${a.type}" (respond|fail|passthrough|modify|sequence)`,
        ),
      );
  }
}

// Compile one raw rule (already located by name) into a Rule.
function compileRule(name: string, r: RawRule): Rule {
  if (!r || typeof r !== "object") {
    throw new Error(configError(name, "rule must be an object"));
  }
  if (r.path === undefined) {
    throw new Error(configError(name, 'rule is missing "path"'));
  }
  const paths = toStrArray(r.path, "path");
  if (!paths) {
    throw new Error(configError(name, 'rule is missing "path"'));
  }
  const methods = toStrArray(r.method, "method");
  if (methods) {
    for (const m of methods) {
      if (!/^[A-Za-z]+$/.test(m) && m !== "*") {
        throw new Error(configError(name, `invalid method "${m}"`));
      }
    }
  }
  if (r.log !== undefined && typeof r.log !== "boolean") {
    throw new Error(configError(name, `"log" must be a boolean (got ${JSON.stringify(r.log)})`));
  }
  const ruleLog = r.log === true;
  let rawAction: unknown;
  if (r.sequence !== undefined && r.action === undefined) {
    rawAction = { steps: r.sequence, type: "sequence" };
  } else if (r.action === undefined) {
    throw new Error(configError(name, 'rule is missing "action" (or the "sequence" shorthand)'));
  } else {
    rawAction = r.action;
  }
  let action: Action;
  const rawObj = rawAction as Record<string, unknown>;
  if (rawObj.type === "sequence" || Array.isArray(rawObj.steps)) {
    const steps = rawObj.steps;
    if (!Array.isArray(steps) || !steps.length) {
      throw new Error(configError(name, '"sequence" must be a non-empty array of steps'));
    }
    action = {
      steps: steps.map((s, j) => normalizeAction(s, name, `sequence step ${j + 1}`)),
      type: "sequence",
    };
  } else {
    action = normalizeAction(rawAction, name, "action");
  }
  return {
    action,
    log: ruleLog,
    methods: methods ? methods.map((m) => m.toUpperCase()) : null,
    name,
    paths,
    regexes: paths.map((p) => compilePattern(p, name)),
    seq: 0, // sequence cursor
  };
}

// Load and validate a config file. `rules` may be an array (legacy, names
// optional) or an object mapping rule name -> rule. When `profiles` is
// present, `activeProfile` (or the profileOverride argument) selects an
// ordered subset of rule names; "*" enables every rule in definition order.
// Throws on any problem — callers decide whether that is fatal (initial load)
// or just a rejected hot-reload.
export function loadConfig(file: string, profileOverride?: string): Config {
  let raw: string;
  try {
    raw = fs.readFileSync(file, "utf8");
  } catch (e) {
    throw new Error(`cannot read config file "${file}": ${(e as Error).message}`);
  }
  let data: RawConfig;
  try {
    data = parseJsonc(raw, file) as RawConfig;
  } catch (e) {
    throw new Error((e as Error).message);
  }
  if (!data || typeof data !== "object" || Array.isArray(data)) {
    throw new Error(`config file "${file}" must contain a JSON object`);
  }
  const upstream = (
    data.upstream && typeof data.upstream === "object" && !Array.isArray(data.upstream)
      ? data.upstream
      : {}
  ) as Record<string, string>;
  for (const [h, v] of Object.entries(upstream)) {
    if (typeof v !== "string" || !v) {
      throw new Error(`"upstream.${h}" must be a non-empty string (IP[:port])`);
    }
  }

  // "rewrite": original host -> target host[:port]. Every request to an
  // original host is transparently forwarded to its target (SNI + Host
  // header rewritten, path preserved) in EVERY profile — rules still match
  // against the ORIGINAL URL. Keys are also hijacked via /etc/hosts.
  const rewrite: Record<string, string> = {};
  if (data.rewrite !== undefined) {
    if (!data.rewrite || typeof data.rewrite !== "object" || Array.isArray(data.rewrite)) {
      throw new Error('"rewrite" must be an object mapping hostname -> target hostname[:port]');
    }
    for (const [from, to] of Object.entries(data.rewrite as Record<string, unknown>)) {
      if (typeof to !== "string" || !to) {
        throw new Error(`"rewrite.${from}" must be a non-empty string (target hostname[:port])`);
      }
      rewrite[from.toLowerCase()] = to;
    }
  }

  // Normalize "rules" into an ordered [name, rawRule] list.
  const entries: [string, RawRule][] = [];
  if (Array.isArray(data.rules)) {
    (data.rules as unknown[]).forEach((r, i) => {
      const name =
        r && typeof r === "object" && (r as RawRule).name
          ? String((r as RawRule).name)
          : `rule#${i + 1}`;
      entries.push([name, r as RawRule]);
    });
  } else if (data.rules && typeof data.rules === "object") {
    for (const [name, r] of Object.entries(data.rules as Record<string, unknown>)) {
      entries.push([name, r as RawRule]);
    }
  } else {
    throw new Error(`config file "${file}" is missing "rules" (array or object of named rules)`);
  }
  const seen = new Set<string>();
  for (const [name] of entries) {
    if (seen.has(name)) {
      throw new Error(`duplicate rule name "${name}"`);
    }
    seen.add(name);
  }

  // Resolve the active profile -> ordered list of rule names.
  const profiles =
    data.profiles && typeof data.profiles === "object" && !Array.isArray(data.profiles)
      ? (data.profiles as Record<string, RawProfile>)
      : null;
  const hasProfiles = !!profiles && Object.keys(profiles).length > 0;
  const requested =
    profileOverride !== undefined
      ? profileOverride
      : data.activeProfile !== undefined
        ? String(data.activeProfile)
        : undefined;
  let profile: string | null = null;
  let activeNames: string[];
  if (hasProfiles) {
    if (requested === undefined) {
      throw new Error('"profiles" is defined but "activeProfile" is missing');
    }
    if (!(requested in profiles!)) {
      throw new Error(
        `activeProfile "${requested}" not found in "profiles" (have: ${Object.keys(profiles!).join(", ")})`,
      );
    }
    profile = requested;
    const refsRaw = profiles![requested]!.rules;
    if (refsRaw === undefined) {
      throw new Error(
        `profiles.${requested} must define "rules" (array of rule names, a single name, or "*")`,
      );
    }
    const refs = Array.isArray(refsRaw) ? refsRaw : [refsRaw];
    if (!refs.every((x) => typeof x === "string" && x)) {
      throw new Error(
        `profiles.${requested}.rules must be an array of rule names, a single name, or "*" (got ${JSON.stringify(refsRaw)})`,
      );
    }
    if (refs.length === 1 && refs[0] === "*") {
      activeNames = entries.map(([n]) => n);
    } else {
      for (const n of refs as string[]) {
        if (!seen.has(n)) {
          throw new Error(
            `profile "${requested}" references unknown rule "${n}" (defined: ${[...seen].join(", ")})`,
          );
        }
      }
      activeNames = refs as string[];
    }
  } else {
    if (requested !== undefined) {
      throw new Error('"activeProfile" is set but "profiles" is missing');
    }
    activeNames = entries.map(([n]) => n);
  }

  const byName = new Map(entries);
  const rules = activeNames.map((n) => compileRule(n, byName.get(n)!));

  // Hosts referenced by ANY rule of ANY profile, plus every rewrite key (the
  // rewrite applies in every profile, even rule-less ones): the /etc/hosts
  // hijack is installed once at startup, so switching profiles never needs a
  // restart.
  const allHosts = [
    ...new Set([
      ...Object.keys(rewrite),
      ...entries.flatMap(([, r]) => {
        const paths = Array.isArray(r?.path) ? r.path : [r?.path];
        return paths
          .filter((p): p is string => typeof p === "string")
          .map(hostFromPattern)
          .filter((h): h is string => !!h);
      }),
    ]),
  ];

  return { allHosts, file, profile, rewrite, rules, upstream };
}

function hostFromPattern(p: string): string | null {
  // extract hostname from a path pattern for hijacking purposes
  const m = /^[a-zA-Z*][a-zA-Z0-9+.*-]*:\/\/([^/*]+)/.exec(p);
  if (!m) {
    return null;
  }
  let host = m[1]!;
  const c = host.indexOf(":");
  if (c !== -1) {
    host = host.slice(0, c);
  }
  if (/^[*.]/.test(host)) {
    return null;
  } // wildcard hosts cannot be hijacked (use explicit proxy mode)
  return host.toLowerCase();
}
