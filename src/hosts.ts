/*
 * /etc/hosts hijack — install/remove the marked 127.0.0.1 block that
 * redirects configured hosts to the local proxy.
 */
import fs from "node:fs";

const HOSTS_BEGIN = "# --- mocknet BEGIN (do not edit) ---";
const HOSTS_END = "# --- mocknet END ---";

/* ------------------------------------------------------------------ */
/* /etc/hosts hijack                                                   */
/* ------------------------------------------------------------------ */

function stripHostsBlock(text: string): string {
  const lines = text.split("\n");
  const out: string[] = [];
  let inBlock = false;
  for (const l of lines) {
    if (l.trim() === HOSTS_BEGIN) {
      inBlock = true;
      continue;
    }
    if (l.trim() === HOSTS_END) {
      inBlock = false;
      continue;
    }
    if (!inBlock) {
      out.push(l);
    }
  }
  return out.join("\n").replace(/\n{3,}$/, "\n");
}

export function installHostsBlock(hosts: string[], hostsFile: string): void {
  const text = fs.readFileSync(hostsFile, "utf8");
  const base = stripHostsBlock(text);
  const block = [HOSTS_BEGIN, ...hosts.map((h) => `127.0.0.1\t${h}`), HOSTS_END, ""].join("\n");
  fs.writeFileSync(hostsFile, base.replace(/\n*$/, "\n") + block);
}

export function restoreHostsFile(hostsFile: string): boolean {
  try {
    const text = fs.readFileSync(hostsFile, "utf8");
    const cleaned = stripHostsBlock(text);
    if (cleaned !== text) {
      fs.writeFileSync(hostsFile, cleaned);
    }
    return true;
  } catch {
    return false;
  }
}
