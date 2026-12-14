/*
 * Matching — first active rule whose methods + path patterns match wins.
 */
import type { Config, Rule } from "./config.ts";

export function matchRule(
  cfg: Config,
  method: string,
  url: string,
): { index: number; rule: Rule } | null {
  for (let i = 0; i < cfg.rules.length; i++) {
    const r = cfg.rules[i]!;
    if (r.methods && !r.methods.includes(method.toUpperCase()) && !r.methods.includes("*")) {
      continue;
    }
    if (r.regexes.some((re) => re.test(url))) {
      return { index: i, rule: r };
    }
  }
  return null;
}

export function configHosts(cfg: Config): string[] {
  // All hosts referenced by any rule of any profile (computed at load time),
  // so that switching activeProfile never requires re-hijacking /etc/hosts.
  return cfg.allHosts;
}
