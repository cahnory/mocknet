/*
 * Certificates — DER/X.509 in pure JS (no openssl dependency): a persistent
 * local root CA plus on-the-fly leaf certificates signed per SNI host.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import tls from "node:tls";
import type { SecureContext } from "node:tls";

import { log } from "./log.ts";

/* ------------------------------------------------------------------ */
/* DER / X.509 (pure JS, so no openssl dependency)                     */
/* ------------------------------------------------------------------ */

function derLen(n: number): Buffer {
  if (n < 0x80) {
    return Buffer.from([n]);
  }
  const bytes: number[] = [];
  while (n) {
    bytes.unshift(n & 0xff);
    n = Math.floor(n / 256);
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
function tlv(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), derLen(content.length), content]);
}
const SEQ = (c: Buffer): Buffer => tlv(0x30, c);
const SET = (c: Buffer): Buffer => tlv(0x31, c);
const INT = (c: Buffer): Buffer => {
  if (!c.length) {
    c = Buffer.from([0]);
  }
  if ((c[0] ?? 0) & 0x80) {
    c = Buffer.concat([Buffer.from([0]), c]);
  }
  return tlv(0x02, c);
};
const BITSTR = (c: Buffer, unused = 0): Buffer =>
  tlv(0x03, Buffer.concat([Buffer.from([unused]), c]));
const NULL = (): Buffer => tlv(0x05, Buffer.alloc(0));
const BOOL = (v: boolean): Buffer => tlv(0x01, Buffer.from([v ? 0xff : 0x00]));
function OID(str: string): Buffer {
  const p = str.split(".").map(Number);
  const out: number[] = [(p[0] ?? 0) * 40 + (p[1] ?? 0)];
  for (let i = 2; i < p.length; i++) {
    let n = p[i] ?? 0;
    const stack = [n & 0x7f];
    n >>>= 7;
    while (n) {
      stack.unshift((n & 0x7f) | 0x80);
      n >>>= 7;
    }
    out.push(...stack);
  }
  return tlv(0x06, Buffer.from(out));
}
const ALG_SHA256RSA = (): Buffer => SEQ(Buffer.concat([OID("1.2.840.113549.1.1.11"), NULL()]));
// rsaEncryption AlgorithmIdentifier MUST carry NULL parameters (RFC 8017).
// BoringSSL (Chrome/Electron) rejects the SPKI with decode_error (alert 50)
// when they are absent; OpenSSL/LibreSSL tolerate it — which is why only
// Chrome failed with ERR_SSL_PROTOCOL_ERROR.
const ALG_RSA = (): Buffer => SEQ(Buffer.concat([OID("1.2.840.113549.1.1.1"), NULL()]));

function x509Name(cn: string): Buffer {
  return SEQ(SET(SEQ(Buffer.concat([OID("2.5.4.3"), tlv(0x0c, Buffer.from(cn))]))));
}
function utcTime(d: Date): Buffer {
  const p = (n: number): string => String(n).padStart(2, "0");
  return tlv(
    0x17,
    Buffer.from(
      `${p(d.getUTCFullYear() % 100)}${p(d.getUTCMonth() + 1)}${p(d.getUTCDate())}` +
        `${p(d.getUTCHours())}${p(d.getUTCMinutes())}${p(d.getUTCSeconds())}Z`,
    ),
  );
}
function extension(oidStr: string, critical: boolean, value: Buffer): Buffer {
  const parts: Buffer[] = [OID(oidStr)];
  if (critical) {
    parts.push(BOOL(true));
  }
  parts.push(tlv(0x04, value)); // OCTET STRING wrapping the DER value
  return SEQ(Buffer.concat(parts));
}
function randomSerial(): Buffer {
  const s = crypto.randomBytes(16);
  s[0] = (s[0] ?? 0) & 0x7f;
  if (s[0] === 0) {
    s[0] = 1;
  }
  return s;
}

interface CertParams {
  ca?: boolean;
  days: number;
  isCA: boolean;
  issuerCN: string;
  issuerKeyDer?: Buffer; // for authorityKeyIdentifier (leaf certs)
  publicKeyDer: Buffer;
  sanHosts?: string[];
  signKey: crypto.KeyObject;
  subjectCN: string;
}

function makeCert({
  days,
  isCA,
  issuerCN,
  issuerKeyDer,
  publicKeyDer,
  sanHosts,
  signKey,
  subjectCN,
}: CertParams): Buffer {
  const now = new Date();
  const notAfter = new Date(now.getTime() + days * 86400000);
  // RFC 5280 key identifiers: SHA-1 of the subjectPublicKey BIT STRING content
  const skid = crypto.createHash("sha1").update(publicKeyDer).digest();
  const exts: Buffer[] = [];
  // basicConstraints
  exts.push(extension("2.5.29.19", true, isCA ? SEQ(BOOL(true)) : SEQ(BOOL(false))));
  // keyUsage: digitalSignature|keyEncipherment (leaf) or keyCertSign|cRLSign (CA)
  exts.push(extension("2.5.29.15", true, BITSTR(Buffer.from([isCA ? 0x06 : 0xa0]), isCA ? 1 : 5)));
  // subjectKeyIdentifier
  exts.push(extension("2.5.29.14", false, tlv(0x04, skid)));
  if (!isCA) {
    // subjectAltName: DNS names
    const sans = (sanHosts ?? []).map((h) => tlv(0x82, Buffer.from(h)));
    exts.push(extension("2.5.29.17", false, SEQ(Buffer.concat(sans))));
    // authorityKeyIdentifier: keyIdentifier = SHA-1 of the issuer's public key
    if (issuerKeyDer) {
      const akid = issuerKeyDer ? crypto.createHash("sha1").update(issuerKeyDer).digest() : null;
      if (akid) {
        exts.push(extension("2.5.29.35", false, SEQ(tlv(0x80, akid))));
      }
    }
  }
  const tbs = SEQ(
    Buffer.concat([
      tlv(0xa0, INT(Buffer.from([2]))), // version v3
      INT(randomSerial()),
      ALG_SHA256RSA(),
      x509Name(issuerCN),
      SEQ(Buffer.concat([utcTime(now), utcTime(notAfter)])),
      x509Name(subjectCN),
      SEQ(Buffer.concat([ALG_RSA(), BITSTR(publicKeyDer)])), // SubjectPublicKeyInfo
      tlv(0xa3, SEQ(Buffer.concat(exts))),
    ]),
  );
  const sig = crypto.sign("sha256", tbs, signKey);
  return tlv(0x30, Buffer.concat([tbs, ALG_SHA256RSA(), BITSTR(sig)]));
}

function pem(tag: string, der: Buffer): string {
  const b64 =
    der
      .toString("base64")
      .match(/.{1,64}/g)
      ?.join("\n") ?? "";
  return `-----BEGIN ${tag}-----\n${b64}\n-----END ${tag}-----\n`;
}

interface LeafEntry {
  cert: string;
  key: string;
}

export class CertAuthority {
  dir: string;
  leafCache = new Map<string, LeafEntry>(); // host -> {key, cert}
  caKey!: crypto.KeyObject;
  caPubDer!: Buffer;
  caCert!: Buffer;
  caCertPem!: string;
  caKeyPath: string;
  caCertPath: string;

  constructor(dir: string) {
    this.dir = dir;
    fs.mkdirSync(dir, { recursive: true });
    this.caKeyPath = path.join(dir, "ca.key");
    this.caCertPath = path.join(dir, "ca.crt");
    if (fs.existsSync(this.caKeyPath) && fs.existsSync(this.caCertPath)) {
      this.caKey = crypto.createPrivateKey(fs.readFileSync(this.caKeyPath));
      this.caPubDer = crypto
        .createPublicKey(this.caKey)
        .export({ format: "der", type: "pkcs1" }) as Buffer;
      this.caCert = fs.readFileSync(this.caCertPath);
      this.caCertPem = this.caCert.toString();
    } else {
      const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
      const pubDer = publicKey.export({ format: "der", type: "pkcs1" }) as Buffer;
      const cert = makeCert({
        ca: true,
        days: 3650,
        isCA: true,
        issuerCN: "MockNet Root CA",
        publicKeyDer: pubDer,
        signKey: privateKey,
        subjectCN: "MockNet Root CA",
      });
      this.caKey = privateKey;
      this.caPubDer = pubDer;
      this.caCert = Buffer.from(pem("CERTIFICATE", cert));
      this.caCertPem = this.caCert.toString();
      fs.writeFileSync(this.caKeyPath, privateKey.export({ format: "pem", type: "pkcs8" }), {
        mode: 0o600,
      });
      fs.writeFileSync(this.caCertPath, this.caCert);
      log(`generated CA certificate in ${this.caCertPath}`);
    }
  }
  leaf(host: string): LeafEntry {
    const cached = this.leafCache.get(host);
    if (cached) {
      return cached;
    }
    const { privateKey, publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
    const pubDer = publicKey.export({ format: "der", type: "pkcs1" }) as Buffer;
    const sans = [host];
    const labels = host.split(".");
    if (labels.length > 2) {
      sans.push("*." + labels.slice(1).join("."));
    }
    const cert = makeCert({
      ca: false,
      days: 825,
      isCA: false,
      issuerCN: "MockNet Root CA",
      issuerKeyDer: this.caPubDer,
      publicKeyDer: pubDer,
      sanHosts: sans,
      signKey: this.caKey,
      subjectCN: host,
    });
    const entry: LeafEntry = {
      cert: pem("CERTIFICATE", cert),
      key: privateKey.export({ format: "pem", type: "pkcs8" }) as string,
    };
    this.leafCache.set(host, entry);
    return entry;
  }
  secureContext(host: string): SecureContext {
    const l = this.leaf(host);
    return tls.createSecureContext({ ca: this.caCertPem, cert: l.cert, key: l.key });
  }
}
