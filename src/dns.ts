/*
 * DNS — resolution via c-ares (bypasses /etc/hosts, so the hijack does not
 * break the real lookup), with optional per-host upstream IP[:port] pins.
 */
import dns from "node:dns";

import { warn } from "./log.ts";

/* ------------------------------------------------------------------ */
/* DNS (bypasses /etc/hosts)                                           */
/* ------------------------------------------------------------------ */

export class Resolver {
  upstream: Record<string, string>;
  cache = new Map<string, string>();
  constructor(upstreamMap?: Record<string, string>) {
    this.upstream = upstreamMap ?? {};
  }
  async lookup(host: string): Promise<string | null> {
    host = host.toLowerCase();
    if (this.upstream[host]) {
      return this.upstream[host] ?? null;
    }
    const cached = this.cache.get(host);
    if (cached !== undefined) {
      return cached;
    }
    let ip: string | null = null;
    try {
      const addrs = await dns.promises.resolve4(host); // c-ares: ignores /etc/hosts
      ip = addrs[0] ?? null;
    } catch (e) {
      warn(`cannot resolve real IP for ${host}: ${(e as Error).message}`);
    }
    if (ip) {
      this.cache.set(host, ip);
    }
    return ip;
  }
}
