/*
 * Modify — patch properties inside a real (proxied) JSON response.
 *
 * `set` keys are JSONPath expressions, a subset of RFC 9535 parsed here
 * (no library, the project stays dependency-free):
 *   $.result.data.codeTabEnabled   child members (dot shorthand)
 *   $['result']["data"]             bracketed, quoted names
 *   $[0].result / $[-1]             array index (negative = from the end)
 *   $[*] / $.result.*              wildcard: every element / every value
 *   $..codeTabEnabled              recursive descent: that member at any depth
 * Slices ($[1:3]) and filters ($[?(...)] ) are rejected at config load.
 *
 * Paths are queries: only nodes that exist are replaced, so a wildcard can
 * never inject a field into unrelated parts of a batched tRPC response.
 */

type Selector =
  | { kind: "child"; name: string }
  | { kind: "descendant"; sel: Selector }
  | { kind: "index"; n: number }
  | { kind: "wildcard" };

export interface Edit {
  path: string; // original JSONPath, for logging
  segments: Selector[];
  value: unknown;
}

/* --------------------------- JSONPath parser --------------------------- */

// Parses the supported subset of RFC 9535 into a selector list. Throws with
// the offending position on anything outside the subset.
export function parseJsonPath(path: string): Selector[] {
  if (typeof path !== "string" || !path.startsWith("$")) {
    throw new Error(`invalid JSONPath ${JSON.stringify(path)}: must start with "$"`);
  }
  let i = 1;
  const sels: Selector[] = [];
  const err = (msg: string): Error =>
    new Error(`invalid JSONPath ${JSON.stringify(path)}: ${msg} (position ${i})`);

  // One selector after "..": name shorthand, "*", or a bracket selector.
  function afterDescendant(): Selector {
    if (path[i] === "*") {
      i++;
      return { kind: "wildcard" };
    }
    if (path[i] === "[") {
      return bracket();
    }
    const name = readName();
    if (!name) {
      throw err("expected a member name, '*' or '[' after '..'");
    }
    return { kind: "child", name };
  }

  // Dot-shorthand member name: everything up to the next "." or "[".
  function readName(): string {
    let j = i;
    while (j < path.length && path[j] !== "." && path[j] !== "[") {
      j++;
    }
    const name = path.slice(i, j);
    i = j;
    if (/[*'"\s]/.test(name)) {
      throw err(`bad member name ${JSON.stringify(name)}`);
    }
    return name;
  }

  // Bracket selector: [*], ['name'], ["name"], [n], [-n]. Slices and filters
  // are part of RFC 9535 but not supported here.
  function bracket(): Selector {
    i++; // consume "["
    while (path[i] === " ") {
      i++;
    }
    const c = path[i];
    if (c === "*") {
      i++;
      while (path[i] === " ") {
        i++;
      }
      if (path[i] !== "]") {
        throw err("expected ']' after '*'");
      }
      i++;
      return { kind: "wildcard" };
    }
    if (c === "'" || c === '"') {
      const q = c;
      i++;
      let name = "";
      while (i < path.length && path[i] !== q) {
        if (path[i] === "\\" && i + 1 < path.length) {
          name += path[i + 1];
          i += 2;
        } else {
          name += path[i];
          i++;
        }
      }
      if (path[i] !== q) {
        throw err("unterminated quoted name");
      }
      i++;
      while (path[i] === " ") {
        i++;
      }
      if (path[i] !== "]") {
        throw err("expected ']' after quoted name");
      }
      i++;
      if (!name) {
        throw err("empty member name");
      }
      return { kind: "child", name };
    }
    if (c === "?") {
      throw err("filters [?(...)] are not supported");
    }
    let j = i;
    while (j < path.length && path[j] !== "]") {
      j++;
    }
    const inner = path.slice(i, j).trim();
    if (inner.includes(":")) {
      throw err(`slices [${inner}] are not supported`);
    }
    if (!/^-?\d+$/.test(inner)) {
      throw err(`bad array index ${JSON.stringify(inner)}`);
    }
    i = j + 1; // consume "]"
    return { kind: "index", n: Number(inner) };
  }

  while (i < path.length) {
    const c = path[i]!;
    if (c === ".") {
      if (path[i + 1] === ".") {
        i += 2;
        sels.push({ kind: "descendant", sel: afterDescendant() });
      } else {
        i++;
        if (path[i] === "*") {
          sels.push({ kind: "wildcard" });
          i++;
        } else {
          const name = readName();
          if (!name) {
            throw err("empty member name after '.'");
          }
          sels.push({ kind: "child", name });
        }
      }
    } else if (c === "[") {
      sels.push(bracket());
    } else {
      throw err(`expected "." or "["`);
    }
  }
  return sels;
}

export function compileEdits(set: Record<string, unknown>, rule: string): Edit[] {
  const entries = Object.entries(set);
  if (!entries.length) {
    throw new Error(`rule "${rule}": "set" must be a non-empty object of JSONPath -> value`);
  }
  return entries.map(([path, value]) => {
    let segments: Selector[];
    try {
      segments = parseJsonPath(path);
    } catch (e) {
      throw new Error(`rule "${rule}": ${(e as Error).message}`);
    }
    return { path, segments, value };
  });
}

/* --------------------------- evaluation (set) --------------------------- */

interface Ref {
  key: string | number;
  parent: Record<string, unknown> | unknown[];
}

function forEachChild(node: unknown, fn: (child: unknown) => void): void {
  if (Array.isArray(node)) {
    for (const el of node) {
      fn(el);
    }
  } else if (node !== null && typeof node === "object") {
    for (const k of Object.keys(node as Record<string, unknown>)) {
      fn((node as Record<string, unknown>)[k]);
    }
  }
}

// Collects {parent, key} references for every node the selector list matches.
// Query semantics: non-existent nodes simply match nothing.
function applySel(node: unknown, sel: Selector, rest: Selector[], out: Ref[]): void {
  if (sel.kind === "descendant") {
    applySel(node, sel.sel, rest, out); // try the inner selector here…
    forEachChild(node, (c) => applySel(c, sel, rest, out)); // …and at every depth below
    return;
  }
  if (sel.kind === "child") {
    if (
      node !== null &&
      typeof node === "object" &&
      !Array.isArray(node) &&
      Object.prototype.hasOwnProperty.call(node, sel.name)
    ) {
      if (!rest.length) {
        out.push({ key: sel.name, parent: node as Record<string, unknown> });
      } else {
        applySel((node as Record<string, unknown>)[sel.name], rest[0]!, rest.slice(1), out);
      }
    }
    return;
  }
  if (sel.kind === "index") {
    if (Array.isArray(node)) {
      const idx = sel.n < 0 ? node.length + sel.n : sel.n;
      if (idx >= 0 && idx < node.length) {
        if (!rest.length) {
          out.push({ key: idx, parent: node });
        } else {
          applySel(node[idx], rest[0]!, rest.slice(1), out);
        }
      }
    }
    return;
  }
  // wildcard
  if (Array.isArray(node)) {
    for (let k = 0; k < node.length; k++) {
      if (!rest.length) {
        out.push({ key: k, parent: node });
      } else {
        applySel(node[k], rest[0]!, rest.slice(1), out);
      }
    }
  } else if (node !== null && typeof node === "object") {
    for (const k of Object.keys(node as Record<string, unknown>)) {
      if (!rest.length) {
        out.push({ key: k, parent: node as Record<string, unknown> });
      } else {
        applySel((node as Record<string, unknown>)[k], rest[0]!, rest.slice(1), out);
      }
    }
  }
}

// One replacement actually performed: which JSONPath matched, and the old and
// new values (used for the opt-in per-rule "log" diff in the request log).
interface Change {
  after: unknown;
  before: unknown;
  path: string;
}

interface DocPatch {
  changed: number;
  changes: Change[];
  doc: unknown;
  perEdit: { applied: number; path: string }[];
}

function patchDoc(doc: unknown, edits: Edit[]): DocPatch {
  const perEdit: { applied: number; path: string }[] = [];
  const changes: Change[] = [];
  let changed = 0;
  for (const e of edits) {
    let n: number;
    if (!e.segments.length) {
      changes.push({ after: e.value, before: doc, path: e.path });
      doc = e.value; // "$" alone replaces the whole document
      n = 1;
    } else {
      const refs: Ref[] = [];
      applySel(doc, e.segments[0]!, e.segments.slice(1), refs);
      for (const r of refs) {
        const before = (r.parent as Record<string | number, unknown>)[r.key];
        (r.parent as Record<string | number, unknown>)[r.key] = e.value;
        changes.push({ after: e.value, before, path: e.path });
      }
      n = refs.length;
    }
    perEdit.push({ applied: n, path: e.path });
    changed += n;
  }
  return { changed, changes, doc, perEdit };
}

interface PatchResult {
  changed: number; // nodes replaced
  changes: Change[]; // every replacement: path + old/new value (for logging)
  edits: { applied: number; path: string }[]; // per-edit match count
  text: string; // serialized body to send back
}

// Apply every edit to a parsed JSON document and re-serialize it.
export function patchJson(doc: unknown, edits: Edit[]): PatchResult {
  const r = patchDoc(doc, edits);
  return { changed: r.changed, changes: r.changes, edits: r.perEdit, text: JSON.stringify(r.doc) };
}

// Try whole-body JSON first; if that fails, try newline-delimited JSON
// (tRPC httpBatchStreamLink replies are a stream of JSON chunks, one per
// line). Returns null when the body is neither — caller passes it through
// untouched.
export function patchBody(body: string, edits: Edit[]): PatchResult | null {
  try {
    return patchJson(JSON.parse(body), edits);
  } catch {
    // not a single JSON document — try JSONL
  }
  const lines = body.split("\n");
  const parsed: (unknown | undefined)[] = [];
  let allJson = true;
  for (const line of lines) {
    if (!line.trim()) {
      parsed.push(undefined); // keep blank lines in place
      continue;
    }
    try {
      parsed.push(JSON.parse(line));
    } catch {
      allJson = false;
      break;
    }
  }
  if (!allJson || !parsed.some((p) => p !== undefined)) {
    return null;
  }
  let changed = 0;
  const changes: Change[] = [];
  const perEdit = edits.map((e) => ({ applied: 0, path: e.path }));
  const out = parsed.map((doc, i) => {
    if (doc === undefined) {
      return lines[i] ?? "";
    }
    const r = patchDoc(doc, edits);
    changed += r.changed;
    changes.push(...r.changes);
    for (let j = 0; j < edits.length; j++) {
      perEdit[j]!.applied += r.perEdit[j]!.applied;
    }
    return JSON.stringify(r.doc);
  });
  return { changed, changes, edits: perEdit, text: out.join("\n") };
}
