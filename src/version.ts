/*
 * Package version — imported straight from package.json (single source of
 * truth). `with { type: "json" }` is native in Node >= 22.5; tsdown inlines
 * the JSON into the dist bundle at build time.
 */
import pkg from "../package.json" with { type: "json" };

export const VERSION: string = pkg.version;
