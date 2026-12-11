/**
 * ShardVeil Protocol Codec for Cloudflare Workers Serverless Exit (Entry 1A).
 *
 * Byte-for-byte interoperable with Rust `shardveil-core` (`direct 1+0+0`, `--no-encrypt` plaintext
 * U5SV1 suite=0x00, SV5MP `.idex` pointer, builtin codebook S3 object key derivation, and
 * `shardveil-agent::proxy` multiplexed `ProxyFrame` batch encoding).
 */

import { Blake3Hasher, blake3Hash } from "./blake3";
import { constantTimeEqual, sha256, toHex } from "./sigv4";

const ENC = new TextEncoder();
const DEC = new TextDecoder();

// Built-in codebook metadata (must match Rust `Codebook::builtin()` byte-for-byte).
export const BUILTIN_CODEBOOK_ID = hexToBytes("f9c5100f911eaa4cec4571a78e5acd96");

const CODEBOOK_PREFIXES = [
  "assets/chunks",
  "telemetry/v2/batches",
  "cdn/tiles",
  "media/segments",
  "cache/blobs",
  "analytics/parts",
  "static/bundles",
  "runtime/packs",
];

const CODEBOOK_STEMS = [
  "chunk",
  "part",
  "tile",
  "seg",
  "blob",
  "frame",
  "pack",
  "block",
  "batch",
  "slice",
  "asset",
  "unit",
];

const CODEBOOK_EXTENSIONS: Array<{ ext: string; contentType: string }> = [
  { ext: ".dat", contentType: "application/octet-stream" },
  { ext: ".bin", contentType: "application/octet-stream" },
  { ext: ".pack", contentType: "application/octet-stream" },
  { ext: ".seg", contentType: "application/octet-stream" },
  { ext: ".wasm", contentType: "application/wasm" },
  { ext: ".webp", contentType: "image/webp" },
  { ext: ".gz", contentType: "application/gzip" },
  { ext: ".parquet", contentType: "application/vnd.apache.parquet" },
];

// RFC 8410 PKCS#8 v1 prefixes for importing raw 32-byte Ed25519 / X25519 private keys in WebCrypto
const ED25519_PKCS8_PREFIX = hexToBytes("302e020100300506032b657004220420");
const X25519_PKCS8_PREFIX = hexToBytes("302e020100300506032b656e04220420");

const SEED_EXPAND_SALT = ENC.encode("shardveil-identity-seed-v1");
const CHANNEL_ROOT_SALT = ENC.encode("shardveil-channel-root-v1");
const SCHEDULE_KEY_DOMAIN = "shardveil-epoch-schedule-v1";
const OBJECT_KEY_DOMAIN = "shardveil-codebook-s3-key-v1";
const SHARD_ROOT_DOMAIN = "shardveil-shard-root-v1";

export const FLAG_IDEX_PLAINTEXT = 0x04;
export const IDEX_RING_WINDOW_MAX = 8;

export const U5SV1_MAGIC = ENC.encode("U5SV1");
export const U5SV1_VERSION = 0x01;
export const U5SV1_SUITE_PLAINTEXT_NONE = 0x00;
export const U5SV1_HEADER_LEN = 76;
const FLAG_COMPRESSED = 0x01;
const COMPRESS_MIN_BYTES = 256;

export const MESSAGE_KIND_TUNNEL_DATA = 0x10;
export const OP_DATA = 0x02;
export const OP_CLOSE = 0x03;
export const OP_PROXY_OPEN = 0x10;
export const OP_PROXY_OPEN_ACK = 0x11;

export const STATUS_OK = 0x00;
export const STATUS_GENERAL_FAILURE = 0x01;
export const STATUS_NOT_ALLOWED = 0x02;
export const STATUS_HOST_UNREACHABLE = 0x03;
export const STATUS_CONN_REFUSED = 0x04;

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim();
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64.trim());
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function base64UrlToBytes(b64u: string): Uint8Array {
  let s = b64u.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4 !== 0) s += "=";
  return base64ToBytes(s);
}

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

export function u16BE(v: number): Uint8Array {
  return new Uint8Array([(v >>> 8) & 0xff, v & 0xff]);
}

export function u32BE(v: number): Uint8Array {
  return new Uint8Array([(v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff]);
}

export function u64BE(v: number | bigint): Uint8Array {
  const b = typeof v === "bigint" ? v : BigInt(v);
  const out = new Uint8Array(8);
  for (let i = 7; i >= 0; i--) {
    out[i] = Number((b >> BigInt((7 - i) * 8)) & 0xffn);
  }
  return out;
}

export function readU16BE(buf: Uint8Array, off: number): number {
  return ((buf[off] << 8) | buf[off + 1]) >>> 0;
}

export function readU32BE(buf: Uint8Array, off: number): number {
  return (
    ((buf[off] << 24) | (buf[off + 1] << 16) | (buf[off + 2] << 8) | buf[off + 3]) >>> 0
  );
}

export function readU64BE(buf: Uint8Array, off: number): number {
  let n = 0n;
  for (let i = 0; i < 8; i++) n = (n << 8n) | BigInt(buf[off + i]);
  return Number(n);
}

// MARK: - Identity & Symmetric Channel Root Key Derivation (Native WebCrypto BoringSSL)

export interface PublicIdentity {
  ed25519Pub: Uint8Array; // 32B
  x25519Pub: Uint8Array; // 32B
  rawBytes: Uint8Array; // 64B
  publicLine: string;
  fingerprint: string;
}

export interface WorkerIdentity {
  ed25519Seed: Uint8Array;
  x25519Secret: Uint8Array;
  x25519PrivKey: CryptoKey;
  publicIdentity: PublicIdentity;
}

async function hkdfSha256(
  ikm: Uint8Array,
  salt: Uint8Array,
  info: Uint8Array,
  lengthBytes: number,
): Promise<Uint8Array> {
  const baseKey = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt, info },
    baseKey,
    lengthBytes * 8,
  );
  return new Uint8Array(bits);
}

export async function deriveWorkerIdentity(masterSeedB64: string): Promise<WorkerIdentity> {
  const seed = base64ToBytes(masterSeedB64);
  if (seed.length !== 32) {
    throw new Error(`WORKER_MASTER_SEED_B64 must decode to 32 bytes (got ${seed.length})`);
  }
  const ed25519Seed = await hkdfSha256(seed, SEED_EXPAND_SALT, ENC.encode("ed25519-identity"), 32);
  const x25519Secret = await hkdfSha256(seed, SEED_EXPAND_SALT, ENC.encode("x25519-static"), 32);

  const edPriv = await crypto.subtle.importKey(
    "pkcs8",
    concatBytes(ED25519_PKCS8_PREFIX, ed25519Seed),
    { name: "Ed25519" },
    true,
    ["sign"],
  );
  const edJwk = (await crypto.subtle.exportKey("jwk", edPriv)) as JsonWebKey;
  if (!edJwk.x) throw new Error("WebCrypto Ed25519 JWK missing public key 'x'");
  const ed25519Pub = base64UrlToBytes(edJwk.x);

  const xPriv = await crypto.subtle.importKey(
    "pkcs8",
    concatBytes(X25519_PKCS8_PREFIX, x25519Secret),
    { name: "X25519" },
    true,
    ["deriveBits"],
  );
  const xJwk = (await crypto.subtle.exportKey("jwk", xPriv)) as JsonWebKey;
  if (!xJwk.x) throw new Error("WebCrypto X25519 JWK missing public key 'x'");
  const x25519Pub = base64UrlToBytes(xJwk.x);

  const rawBytes = concatBytes(ed25519Pub, x25519Pub);
  const fpDigest = await sha256(rawBytes);
  const fpB64NoPad = bytesToBase64(fpDigest).replace(/=+$/, "");

  return {
    ed25519Seed,
    x25519Secret,
    x25519PrivKey: xPriv,
    publicIdentity: {
      ed25519Pub,
      x25519Pub,
      rawBytes,
      publicLine: `shardveil-v1 ${bytesToBase64(rawBytes)}`,
      fingerprint: `SHA256:${fpB64NoPad}`,
    },
  };
}

export async function parsePublicIdentityLine(line: string): Promise<PublicIdentity> {
  const parts = line.trim().split(/\s+/);
  if (parts.length !== 2 || parts[0] !== "shardveil-v1") {
    throw new Error("expected 'shardveil-v1 <base64>' public identity");
  }
  const raw = base64ToBytes(parts[1]);
  if (raw.length !== 64) {
    throw new Error(`public identity must decode to 64 bytes (got ${raw.length})`);
  }
  const ed25519Pub = raw.slice(0, 32);
  const x25519Pub = raw.slice(32, 64);
  const fpDigest = await sha256(raw);
  const fpB64NoPad = bytesToBase64(fpDigest).replace(/=+$/, "");
  return {
    ed25519Pub,
    x25519Pub,
    rawBytes: raw,
    publicLine: `shardveil-v1 ${bytesToBase64(raw)}`,
    fingerprint: `SHA256:${fpB64NoPad}`,
  };
}

function compareBytesLex(a: Uint8Array, b: Uint8Array): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return a.length - b.length;
}

export async function deriveChannelRootKey(
  local: WorkerIdentity,
  peer: PublicIdentity,
  channelId: string,
  psk?: Uint8Array,
): Promise<Uint8Array> {
  const peerXPub = await crypto.subtle.importKey("raw", peer.x25519Pub, { name: "X25519" }, false, []);
  const dhBits = await crypto.subtle.deriveBits(
    { name: "X25519", public: peerXPub } as unknown as SubtleCryptoDeriveKeyAlgorithm,
    local.x25519PrivKey,
    256,
  );
  const dh = new Uint8Array(dhBits);
  if (dh.every((b) => b === 0)) {
    throw new Error("rejected low-order X25519 shared secret");
  }

  const [first, second] =
    compareBytesLex(local.publicIdentity.rawBytes, peer.rawBytes) <= 0
      ? [local.publicIdentity.rawBytes, peer.rawBytes]
      : [peer.rawBytes, local.publicIdentity.rawBytes];

  const ikm = psk && psk.length > 0 ? concatBytes(dh, psk) : dh;
  const cidBytes = ENC.encode(channelId);
  const salt = await sha256(
    concatBytes(CHANNEL_ROOT_SALT, first, second, u32BE(cidBytes.length), cidBytes),
  );
  return hkdfSha256(ikm, salt, ENC.encode("shardveil-channel-root-key"), 32);
}

// MARK: - Schedule Key, Object Key & Shard Root Hash (BLAKE3)

export function deriveEpochScheduleKey(
  channelRootKey: Uint8Array,
  channelId: string,
  epoch: number,
  envelopeId: Uint8Array,
  mixSalt: Uint8Array,
): Uint8Array {
  const cidBytes = ENC.encode(channelId);
  return Blake3Hasher.newDeriveKey(SCHEDULE_KEY_DOMAIN)
    .update(channelRootKey)
    .update(u32BE(cidBytes.length))
    .update(cidBytes)
    .update(u64BE(epoch))
    .update(envelopeId)
    .update(mixSalt)
    .finalize(32);
}

export function deriveBuiltinObjectKey(
  scheduleKey: Uint8Array,
  namespace: string,
  epoch: number,
  slotIndex: number,
): { key: string; contentType: string } {
  const h = Blake3Hasher.newDeriveKey(OBJECT_KEY_DOMAIN)
    .update(scheduleKey)
    .update(BUILTIN_CODEBOOK_ID)
    .update(ENC.encode(namespace))
    .update(u64BE(epoch))
    .update(u16BE(slotIndex))
    .finalize(32);

  const prefixIdx = readU16BE(h, 0) % CODEBOOK_PREFIXES.length;
  const stemIdx = readU16BE(h, 2) % CODEBOOK_STEMS.length;
  const extIdx = readU16BE(h, 4) % CODEBOOK_EXTENSIONS.length;
  const bucketDir = toHex(h.subarray(6, 8));
  const token = toHex(h.subarray(8, 18));

  const prefix = CODEBOOK_PREFIXES[prefixIdx];
  const stem = CODEBOOK_STEMS[stemIdx];
  const ext = CODEBOOK_EXTENSIONS[extIdx];

  const ns = namespace.replace(/^\/+|\/+$/g, "");
  const key = ns
    ? `${ns}/${prefix}/${bucketDir}/${stem}-${token}${ext.ext}`
    : `${prefix}/${bucketDir}/${stem}-${token}${ext.ext}`;
  return { key, contentType: ext.contentType };
}

export function computeSingleShardRootHash(bodyBytes: Uint8Array): Uint8Array {
  return Blake3Hasher.newDeriveKey(SHARD_ROOT_DOMAIN)
    .update(u16BE(0))
    .update(blake3Hash(bodyBytes))
    .finalize(32);
}

// MARK: - Plaintext `.idex` (`SV5MP`) Codec

export interface ShardGeometryJson {
  real_shards: number;
  rs_parity_shards: number;
  decoy_shards: number;
  stripe_size: number;
  min_shard_quantum: number;
}

export interface EpochCommitJson {
  epoch: number;
  committed_at_ms: number;
  envelope_id: number[];
  mix_salt: number[];
  aont_len: number;
  geometry: ShardGeometryJson;
  codebook_id: number[];
  shard_root_hash: number[];
  encryption?: "u5sv1" | "none";
}

export interface IdexDocumentJson {
  magic: string;
  generation: number;
  prev_idex_hash: number[];
  current: EpochCommitJson;
  history: EpochCommitJson[];
  extensions: unknown[];
}

export function decodePlaintextIdex(raw: Uint8Array): IdexDocumentJson {
  if (raw.length < 24) throw new Error(".idex too short");
  const magicStr = DEC.decode(raw.subarray(0, 5));
  const flags = raw[6];
  if ((flags & FLAG_IDEX_PLAINTEXT) === 0) {
    throw new Error(
      "Entry 1A Cloudflare Worker requires `--mode direct --no-encrypt` (plaintext .idex flag 0x04 not set)",
    );
  }
  const disguiseLen = raw[7];
  const bodyLen = readU32BE(raw, 20);
  const headerEnd = 24 + disguiseLen;
  if (headerEnd + bodyLen !== raw.length) {
    throw new Error(".idex length mismatch");
  }
  const bodyStr = DEC.decode(raw.subarray(headerEnd));
  const parsed = JSON.parse(bodyStr) as IdexDocumentJson;
  if (magicStr === "IDEX1") {
    const legacy = parsed as unknown as {
      gen: number;
      prev: number[];
      cur: EpochCommitJson;
    };
    return {
      magic: "idex1",
      generation: legacy.gen,
      prev_idex_hash: legacy.prev,
      current: legacy.cur,
      history: [],
      extensions: [],
    };
  }
  parsed.history = parsed.history ?? [];
  parsed.extensions = parsed.extensions ?? [];
  return parsed;
}

export function encodePlaintextSv5mpIdex(doc: IdexDocumentJson): Uint8Array {
  const payload = ENC.encode(JSON.stringify(doc));
  const header = new Uint8Array(24);
  header.set(ENC.encode("SV5MP"), 0);
  header[5] = 0x03; // SV5MP format version
  header[6] = 0x01 | FLAG_IDEX_PLAINTEXT; // supports_history_ring | plaintext
  header[7] = 0; // disguise_len
  // [8..20] nonce = zeroes
  header.set(u32BE(payload.length), 20);
  return concatBytes(header, payload);
}

// MARK: - Plaintext U5SV1 (`suite = 0x00`) + RFC 1951 Deflate-Raw Codec

async function deflateRaw(input: Uint8Array): Promise<Uint8Array> {
  const cs = new CompressionStream("deflate-raw");
  const writer = cs.writable.getWriter();
  writer.write(input);
  writer.close();
  const ab = await new Response(cs.readable).arrayBuffer();
  return new Uint8Array(ab);
}

async function inflateRaw(input: Uint8Array): Promise<Uint8Array> {
  const ds = new DecompressionStream("deflate-raw");
  const writer = ds.writable.getWriter();
  writer.write(input);
  writer.close();
  const ab = await new Response(ds.readable).arrayBuffer();
  return new Uint8Array(ab);
}

export interface PlainMessage {
  kind: number;
  epoch: number;
  seq: number;
  timestampMs: number;
  envelopeId: Uint8Array;
  senderEd25519Pub: Uint8Array;
  body: Uint8Array;
}

export async function sealPlaintextU5sv1(
  senderEd25519Pub: Uint8Array,
  epoch: number,
  kind: number,
  plaintext: Uint8Array,
): Promise<{ envelope: Uint8Array; envelopeId: Uint8Array }> {
  const envelopeId = new Uint8Array(16);
  crypto.getRandomValues(envelopeId);

  let outerFlags = 0;
  let payloadBytes = plaintext;
  if (plaintext.length >= COMPRESS_MIN_BYTES) {
    const compressed = await deflateRaw(plaintext);
    if (compressed.length < plaintext.length) {
      outerFlags |= FLAG_COMPRESSED;
      payloadBytes = compressed;
    }
  }

  const timestampMs = Date.now();
  const frameLen = 1 + 8 + payloadBytes.length;
  const header = new Uint8Array(U5SV1_HEADER_LEN);
  header.set(U5SV1_MAGIC, 0);
  header[5] = U5SV1_VERSION;
  header[6] = outerFlags;
  header[7] = U5SV1_SUITE_PLAINTEXT_NONE;
  header.set(u64BE(epoch), 8);
  header.set(u64BE(epoch), 16);
  header.set(envelopeId, 24);
  header.set(senderEd25519Pub, 40);
  header.set(u32BE(frameLen), 72);

  const meta = new Uint8Array(9);
  meta[0] = kind;
  meta.set(u64BE(timestampMs), 1);

  return { envelope: concatBytes(header, meta, payloadBytes), envelopeId };
}

export async function openPlaintextU5sv1(
  expectedSenderEd25519Pub: Uint8Array | null,
  envelope: Uint8Array,
): Promise<PlainMessage> {
  if (envelope.length < U5SV1_HEADER_LEN + 9) {
    throw new Error("U5SV1 plaintext frame truncated");
  }
  if (!constantTimeEqual(envelope.subarray(0, 5), U5SV1_MAGIC)) {
    throw new Error("invalid U5SV1 magic");
  }
  if (envelope[5] !== U5SV1_VERSION) {
    throw new Error(`unsupported U5SV1 version ${envelope[5]}`);
  }
  const outerFlags = envelope[6];
  if (envelope[7] !== U5SV1_SUITE_PLAINTEXT_NONE) {
    throw new Error(`expected plaintext U5SV1 suite 0x00, got 0x${envelope[7].toString(16)}`);
  }

  const epoch = readU64BE(envelope, 8);
  const seq = readU64BE(envelope, 16);
  const envelopeId = envelope.slice(24, 40);
  const senderEd25519Pub = envelope.slice(40, 72);
  if (expectedSenderEd25519Pub && !constantTimeEqual(senderEd25519Pub, expectedSenderEd25519Pub)) {
    throw new Error("U5SV1 plaintext sender identity mismatch");
  }
  const frameLen = readU32BE(envelope, 72);
  const frame = envelope.subarray(U5SV1_HEADER_LEN);
  if (frame.length !== frameLen || frame.length < 9) {
    throw new Error("U5SV1 plaintext frame length mismatch");
  }
  const kind = frame[0];
  const timestampMs = readU64BE(frame, 1);
  const rawPayload = frame.subarray(9);
  const body = (outerFlags & FLAG_COMPRESSED) !== 0 ? await inflateRaw(rawPayload) : rawPayload;

  return { kind, epoch, seq, timestampMs, envelopeId, senderEd25519Pub, body };
}

// MARK: - Multiplexed ProxyFrame Batch Codec (`shardveil-agent::proxy` parity)

export interface ProxyFrame {
  op: number;
  streamId: number;
  payload: Uint8Array;
}

export function encodeProxyBatch(frames: ProxyFrame[]): Uint8Array {
  let total = 4;
  for (const f of frames) total += 9 + f.payload.length;
  const out = new Uint8Array(total);
  out.set(u32BE(frames.length), 0);
  let pos = 4;
  for (const f of frames) {
    out[pos] = f.op;
    out.set(u32BE(f.streamId), pos + 1);
    out.set(u32BE(f.payload.length), pos + 5);
    out.set(f.payload, pos + 9);
    pos += 9 + f.payload.length;
  }
  return out;
}

export function decodeProxyBatch(raw: Uint8Array): ProxyFrame[] {
  if (raw.length < 4) throw new Error("proxy batch too short");
  const count = readU32BE(raw, 0);
  const frames: ProxyFrame[] = [];
  let pos = 4;
  for (let i = 0; i < count; i++) {
    if (pos + 9 > raw.length) throw new Error("truncated proxy frame header");
    const op = raw[pos];
    const streamId = readU32BE(raw, pos + 1);
    const len = readU32BE(raw, pos + 5);
    pos += 9;
    if (pos + len > raw.length) throw new Error("truncated proxy frame payload");
    frames.push({ op, streamId, payload: raw.slice(pos, pos + len) });
    pos += len;
  }
  return frames;
}

export function decodeOpenTarget(payload: Uint8Array): { host: string; port: number } {
  if (payload.length < 4) throw new Error("proxy open payload too short");
  const hlen = readU16BE(payload, 0);
  if (payload.length !== 2 + hlen + 2) throw new Error("proxy open payload length mismatch");
  const host = DEC.decode(payload.subarray(2, 2 + hlen));
  const port = readU16BE(payload, 2 + hlen);
  return { host, port };
}

export function encodeOpenAck(status: number, message = ""): Uint8Array {
  const msgBytes = ENC.encode(message);
  const out = new Uint8Array(1 + msgBytes.length);
  out[0] = status;
  out.set(msgBytes, 1);
  return out;
}
