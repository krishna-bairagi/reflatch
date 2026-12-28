/**
 * RefLatch v1.0.0 — RFC 8785 JCS Canonicalization, SHA-256 / SHA-512 / SHA-1 Digests,
 * RFC 6962 `0x00`/`0x01` Odd-Leaf-Safe Merkle Trees, and Canonical Registry Origin Normalizer.
 */

import type { ArchiveEntryMeta } from "./types.ts";

const enc = new TextEncoder();

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) out += bytes[i]!.toString(16).padStart(2, "0");
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim();
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new Error("Invalid hex encoding");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function bytesToBase64(bytes: Uint8Array): string {
  if (typeof Buffer !== "undefined") {
    return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString("base64");
  }
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]!);
  return btoa(bin);
}

export function bytesToBase64UrlNoPad(bytes: Uint8Array): string {
  return bytesToBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Strict canonical RFC 4648 base64 decoder rejecting non-canonical padding/whitespace/garbage. */
export function decodeStrictBase64(b64: string): Uint8Array | null {
  if (typeof b64 !== "string" || b64.length === 0 || b64.length % 4 !== 0) return null;
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(b64)) return null;
  let bytes: Uint8Array;
  if (typeof Buffer !== "undefined") {
    const buf = Buffer.from(b64, "base64");
    bytes = new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  } else {
    const bin = atob(b64);
    bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  }
  // Re-encode check catches non-zero trailing pad bits (non-canonical base64)!
  if (bytesToBase64(bytes) !== b64) return null;
  return bytes;
}

export function canonicalJson(value: unknown): string {
  if (value === null || value === undefined) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new Error(`RFC 8785 JCS forbids non-finite number: ${String(value)}`);
    if (Number.isInteger(value) && Math.abs(value) > Number.MAX_SAFE_INTEGER) {
      throw new Error(`RFC 8785 JCS unsafe integer: ${String(value)}`);
    }
    if (Object.is(value, -0)) return "0";
    return JSON.stringify(value);
  }
  if (typeof value === "string") return JSON.stringify(value);
  if (typeof value === "bigint") throw new Error("RFC 8785 JCS forbids BigInt");
  if (Array.isArray(value)) {
    return "[" + value.map((v) => (v === undefined ? "null" : canonicalJson(v))).join(",") + "]";
  }
  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort();
    return "{" + keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(",") + "}";
  }
  throw new Error(`Unsupported value in canonicalJson: ${typeof value}`);
}

export async function sha256Bytes(data: Uint8Array | string): Promise<Uint8Array> {
  const raw = typeof data === "string" ? enc.encode(data) : data;
  return new Uint8Array(await crypto.subtle.digest("SHA-256", raw as BufferSource));
}

export async function sha256Hex(data: Uint8Array | string): Promise<string> {
  return bytesToHex(await sha256Bytes(data));
}

export async function sha512Base64(data: Uint8Array | string): Promise<string> {
  const raw = typeof data === "string" ? enc.encode(data) : data;
  const dig = new Uint8Array(await crypto.subtle.digest("SHA-512", raw as BufferSource));
  return bytesToBase64(dig);
}

export async function sha1Hex(data: Uint8Array | string): Promise<string> {
  const raw = typeof data === "string" ? enc.encode(data) : data;
  return bytesToHex(new Uint8Array(await crypto.subtle.digest("SHA-1", raw as BufferSource)));
}

/**
 * RFC 6962 style domain-separated Merkle tree (`0x00` leaf / `0x01` internal node) with odd-leaf promotion
 * (NEVER duplicates the odd last leaf — immune to CVE-2012-2459 second-preimage attacks!).
 */
export async function computeMerkleRoot(leafItems: string[]): Promise<string> {
  if (leafItems.length === 0) return sha256Hex(new Uint8Array([0x00]));
  let level: Uint8Array[] = [];
  for (const item of leafItems) {
    const payload = enc.encode(item);
    const tagged = new Uint8Array(1 + payload.length);
    tagged[0] = 0x00;
    tagged.set(payload, 1);
    level.push(await sha256Bytes(tagged));
  }
  while (level.length > 1) {
    const next: Uint8Array[] = [];
    for (let i = 0; i < level.length; i += 2) {
      if (i + 1 === level.length) {
        next.push(level[i]!);
      } else {
        const l = level[i]!;
        const r = level[i + 1]!;
        const buf = new Uint8Array(1 + l.length + r.length);
        buf[0] = 0x01;
        buf.set(l, 1);
        buf.set(r, 1 + l.length);
        next.push(await sha256Bytes(buf));
      }
    }
    level = next;
  }
  return bytesToHex(level[0]!);
}

/** Computes canonical sorted Merkle root over normalized archive entries (path, size, sha256). */
export async function computeEntriesMerkleRoot(entries: ArchiveEntryMeta[]): Promise<string> {
  const sorted = [...entries].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  return computeMerkleRoot(
    sorted.map((e) => canonicalJson({ path: e.path, size: e.size, sha256: e.sha256, mode: e.mode ?? 0o644 }))
  );
}

/** Canonicalizes a registry origin URL (scheme + lowercase host + explicit port + normalized base path; rejects userinfo/query/fragment). */
export function canonicalizeRegistryOrigin(rawUrl: string): string {
  const u = new URL(rawUrl.trim());
  const scheme = u.protocol.toLowerCase();
  if (scheme !== "https:" && scheme !== "http:") {
    throw new Error(`Unsupported registry scheme '${scheme}'`);
  }
  if (u.username || u.password) {
    throw new Error("Registry origin must not embed userinfo credentials");
  }
  if (u.search || u.hash) {
    throw new Error("Registry origin must not include query string or fragment");
  }
  const host = u.hostname.toLowerCase();
  const port = u.port || (scheme === "https:" ? "443" : "80");
  const basePath = u.pathname.replace(/\/+$/, "") || "/";
  return `${scheme}//${host}:${port}${basePath}`;
}

/** Standard IEEE 802.3 CRC-32 table & function. */
const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[i] = c >>> 0;
  }
  return t;
})();

export function crc32(buf: Uint8Array): number {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]!) & 0xff]! ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
