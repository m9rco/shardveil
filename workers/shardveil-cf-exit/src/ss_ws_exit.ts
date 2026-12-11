/**
 * Entry 1C: Standard Shadowsocks AEAD (`aes-256-gcm`) over WebSocket (`v2ray-plugin` / SIP003).
 *
 * 100% wire-compatible with standard Shadowsocks + v2ray-plugin (mode=websocket, tls=true) clients:
 *   - iOS: Shadowrocket, Stash, Surge, Clash Mi, Sing-box
 *   - macOS: Clash Verge / Mihomo, Surge, Sing-box, Shadowrocket (Apple Silicon)
 *   - Windows: v2rayN, Clash Verge / Mihomo, Sing-box, shadowsocks-rust (`sslocal`)
 *   - ShardVeil native CLI: `shardveil proxy-client --ss-ws wss://<host>/ss --ss-password <PASS>`
 *
 * Wire specification (SIP004 AEAD `aes-256-gcm` inside raw WebSocket binary frames):
 *   - Master key: `EVP_BytesToKey(MD5, password_utf8, 32)`
 *   - Per-direction subkey: `HKDF-SHA1(ikm=master_key, salt=32B_random_salt, info="ss-subkey", len=32)`
 *   - Chunk format: `AEAD_Enc(u16_be(len & 0x3FFF)) || AEAD_Enc(payload[0..len])`,
 *     12-byte little-endian nonce starting at 0, incremented after every AEAD operation.
 *   - First decrypted bytes from client carry RFC 1928 SOCKS5 target address (`ATYP`, `ADDR`, `PORT`)
 *     optionally followed immediately by 0-RTT initial TCP payload.
 */

import { dialOutboundTcp, parseOutboundPolicy } from "./outbound";
import { CfExitEnv } from "./r2_exit_do";
import { bytesToBase64, concatBytes, readU16BE, u16BE } from "./shardveil";

const ENC = new TextEncoder();
const DEC = new TextDecoder();

const SS_KEY_LEN = 32;
const SS_SALT_LEN = 32;
const SS_TAG_LEN = 16;
const SS_NONCE_LEN = 12;
const SS_MAX_CHUNK_LEN = 0x3fff; // 16383 bytes
const SS_SUBKEY_INFO = ENC.encode("ss-subkey");

// MARK: - Pure-TS RFC 1321 MD5 (for standard Shadowsocks EVP_BytesToKey)

const MD5_S = new Uint8Array([
  7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14,
  20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15, 21, 6,
  10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
]);

const MD5_K = new Uint32Array([
  0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
  0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
  0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
  0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
  0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
  0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
  0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
  0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
]);

export function md5(input: Uint8Array): Uint8Array {
  const origLen = input.length;
  const bitLen = BigInt(origLen) * 8n;
  const padLen = ((56 - ((origLen + 1) % 64)) + 64) % 64;
  const buf = new Uint8Array(origLen + 1 + padLen + 8);
  buf.set(input, 0);
  buf[origLen] = 0x80;
  const view = new DataView(buf.buffer);
  view.setUint32(buf.length - 8, Number(bitLen & 0xffffffffn), true);
  view.setUint32(buf.length - 4, Number((bitLen >> 32n) & 0xffffffffn), true);

  let a0 = 0x67452301;
  let b0 = 0xefcdab89;
  let c0 = 0x98badcfe;
  let d0 = 0x10325476;
  const M = new Uint32Array(16);

  for (let off = 0; off < buf.length; off += 64) {
    for (let j = 0; j < 16; j++) {
      M[j] = view.getUint32(off + j * 4, true);
    }
    let A = a0;
    let B = b0;
    let C = c0;
    let D = d0;
    for (let i = 0; i < 64; i++) {
      let F: number;
      let g: number;
      if (i < 16) {
        F = (B & C) | (~B & D);
        g = i;
      } else if (i < 32) {
        F = (D & B) | (~D & C);
        g = (5 * i + 1) & 15;
      } else if (i < 48) {
        F = B ^ C ^ D;
        g = (3 * i + 5) & 15;
      } else {
        F = C ^ (B | ~D);
        g = (7 * i) & 15;
      }
      F = (F + A + MD5_K[i] + M[g]) >>> 0;
      A = D;
      D = C;
      const s = MD5_S[i];
      C = B;
      B = (B + (((F << s) | (F >>> (32 - s))) >>> 0)) >>> 0;
    }
    a0 = (a0 + A) >>> 0;
    b0 = (b0 + B) >>> 0;
    c0 = (c0 + C) >>> 0;
    d0 = (d0 + D) >>> 0;
  }

  const out = new Uint8Array(16);
  const ov = new DataView(out.buffer);
  ov.setUint32(0, a0, true);
  ov.setUint32(4, b0, true);
  ov.setUint32(8, c0, true);
  ov.setUint32(12, d0, true);
  return out;
}

export function evpBytesToKey(password: string, keyLen = SS_KEY_LEN): Uint8Array {
  const pass = ENC.encode(password);
  const parts: Uint8Array[] = [];
  let total = 0;
  let prev: Uint8Array | null = null;
  while (total < keyLen) {
    const inp = prev ? concatBytes(prev, pass) : pass;
    prev = md5(inp);
    parts.push(prev);
    total += prev.length;
  }
  return concatBytes(...parts).slice(0, keyLen);
}

async function deriveSsSubkey(masterKey: Uint8Array, salt: Uint8Array): Promise<CryptoKey> {
  const baseKey = await crypto.subtle.importKey("raw", masterKey, "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-1", salt, info: SS_SUBKEY_INFO },
    baseKey,
    SS_KEY_LEN * 8,
  );
  return crypto.subtle.importKey("raw", bits, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

function incrementNonceLE(nonce: Uint8Array): void {
  for (let i = 0; i < nonce.length; i++) {
    nonce[i] = (nonce[i] + 1) & 0xff;
    if (nonce[i] !== 0) break;
  }
}

function formatIpv6(bytes: Uint8Array): string {
  const groups: string[] = [];
  for (let i = 0; i < 16; i += 2) {
    groups.push(readU16BE(bytes, i).toString(16));
  }
  return groups.join(":");
}

/**
 * Attempt to parse RFC 1928 SOCKS5 target address from the start of a decrypted SS stream.
 * Returns `null` if more decrypted bytes are needed.
 */
function tryParseSocks5Address(
  buf: Uint8Array,
): { host: string; port: number; consumed: number } | null {
  if (buf.length < 1) return null;
  const atyp = buf[0];
  if (atyp === 0x01) {
    if (buf.length < 7) return null;
    const host = `${buf[1]}.${buf[2]}.${buf[3]}.${buf[4]}`;
    const port = readU16BE(buf, 5);
    return { host, port, consumed: 7 };
  }
  if (atyp === 0x03) {
    if (buf.length < 2) return null;
    const dlen = buf[1];
    const need = 2 + dlen + 2;
    if (buf.length < need) return null;
    const host = DEC.decode(buf.subarray(2, 2 + dlen));
    const port = readU16BE(buf, 2 + dlen);
    return { host, port, consumed: need };
  }
  if (atyp === 0x04) {
    if (buf.length < 19) return null;
    const host = formatIpv6(buf.subarray(1, 17));
    const port = readU16BE(buf, 17);
    return { host, port, consumed: 19 };
  }
  throw new Error(`unsupported Shadowsocks ATYP 0x${atyp.toString(16)}`);
}

// MARK: - Streaming AEAD (`aes-256-gcm`) Decoder & Encoder

class SsAeadDecoder {
  private readonly masterKey: Uint8Array;
  private subkey: CryptoKey | null = null;
  private readonly nonce = new Uint8Array(SS_NONCE_LEN);
  private buf: Uint8Array = new Uint8Array(0);
  private pendingPayloadLen: number | null = null;

  constructor(masterKey: Uint8Array) {
    this.masterKey = masterKey;
  }

  async feed(chunk: Uint8Array): Promise<Uint8Array[]> {
    this.buf = this.buf.length === 0 ? chunk : concatBytes(this.buf, chunk);
    const outputs: Uint8Array[] = [];

    while (true) {
      if (!this.subkey) {
        if (this.buf.length < SS_SALT_LEN) break;
        const salt = this.buf.slice(0, SS_SALT_LEN);
        this.buf = this.buf.subarray(SS_SALT_LEN);
        this.subkey = await deriveSsSubkey(this.masterKey, salt);
      }

      if (this.pendingPayloadLen === null) {
        const lenFrameSize = 2 + SS_TAG_LEN;
        if (this.buf.length < lenFrameSize) break;
        const encLen = this.buf.slice(0, lenFrameSize);
        this.buf = this.buf.subarray(lenFrameSize);
        const plainLen = new Uint8Array(
          await crypto.subtle.decrypt(
            { name: "AES-GCM", iv: this.nonce, tagLength: 128 },
            this.subkey,
            encLen,
          ),
        );
        incrementNonceLE(this.nonce);
        const rawLen = readU16BE(plainLen, 0);
        if ((rawLen & 0xc000) !== 0 || rawLen === 0) {
          throw new Error(`invalid Shadowsocks chunk length ${rawLen}`);
        }
        this.pendingPayloadLen = rawLen;
      }

      const bodyFrameSize = this.pendingPayloadLen + SS_TAG_LEN;
      if (this.buf.length < bodyFrameSize) break;
      const encBody = this.buf.slice(0, bodyFrameSize);
      this.buf = this.buf.subarray(bodyFrameSize);
      const plainBody = new Uint8Array(
        await crypto.subtle.decrypt(
          { name: "AES-GCM", iv: this.nonce, tagLength: 128 },
          this.subkey,
          encBody,
        ),
      );
      incrementNonceLE(this.nonce);
      this.pendingPayloadLen = null;
      outputs.push(plainBody);
    }

    return outputs;
  }
}

class SsAeadEncoder {
  private readonly masterKey: Uint8Array;
  private subkey: CryptoKey | null = null;
  private saltToSend: Uint8Array | null = null;
  private readonly nonce = new Uint8Array(SS_NONCE_LEN);

  constructor(masterKey: Uint8Array) {
    this.masterKey = masterKey;
  }

  async encode(plaintext: Uint8Array): Promise<Uint8Array> {
    const parts: Uint8Array[] = [];
    if (!this.subkey) {
      const salt = new Uint8Array(SS_SALT_LEN);
      crypto.getRandomValues(salt);
      this.subkey = await deriveSsSubkey(this.masterKey, salt);
      this.saltToSend = salt;
    }
    if (this.saltToSend) {
      parts.push(this.saltToSend);
      this.saltToSend = null;
    }

    let off = 0;
    while (off < plaintext.length) {
      const end = Math.min(off + SS_MAX_CHUNK_LEN, plaintext.length);
      const slice = plaintext.subarray(off, end);
      off = end;

      const encLen = new Uint8Array(
        await crypto.subtle.encrypt(
          { name: "AES-GCM", iv: this.nonce, tagLength: 128 },
          this.subkey,
          u16BE(slice.length),
        ),
      );
      incrementNonceLE(this.nonce);

      const encBody = new Uint8Array(
        await crypto.subtle.encrypt(
          { name: "AES-GCM", iv: this.nonce, tagLength: 128 },
          this.subkey,
          slice,
        ),
      );
      incrementNonceLE(this.nonce);

      parts.push(encLen, encBody);
    }

    return concatBytes(...parts);
  }
}

// MARK: - Entry 1C WebSocket Handler & Config Exporter

export function resolveSsPassword(env: CfExitEnv): string {
  return (env.SS_PASSWORD || env.WORKER_TOKEN || env.S3_SECRET_KEY || "").trim();
}

export function buildSsClientConfigs(
  host: string,
  port: number,
  tls: boolean,
  ssPath: string,
  password: string,
  tag = "ShardVeil-CF",
) {
  const method = "aes-256-gcm";
  const userinfoB64 = bytesToBase64(ENC.encode(`${method}:${password}`)).replace(/=+$/, "");
  const pluginOpts = [
    "v2ray-plugin",
    ...(tls ? ["tls"] : []),
    "mux=0",
    "mode=websocket",
    `host=${host}`,
    `path=${ssPath}`,
  ].join(";");
  const ssUri = `ss://${userinfoB64}@${host}:${port}/?plugin=${encodeURIComponent(pluginOpts)}#${encodeURIComponent(tag)}`;

  const clashYaml = [
    `- name: "${tag}"`,
    `  type: ss`,
    `  server: ${host}`,
    `  port: ${port}`,
    `  cipher: ${method}`,
    `  password: "${password}"`,
    `  udp: false`,
    `  plugin: v2ray-plugin`,
    `  plugin-opts:`,
    `    mode: websocket`,
    `    tls: ${tls ? "true" : "false"}`,
    `    host: ${host}`,
    `    path: "${ssPath}"`,
    `    mux: false`,
  ].join("\n");

  const singboxOutbound = {
    type: "shadowsocks",
    tag,
    server: host,
    server_port: port,
    method,
    password,
    plugin: "v2ray-plugin",
    plugin_opts: `${tls ? "tls;" : ""}mux=0;mode=websocket;host=${host};path=${ssPath}`,
  };

  return {
    cipher: method,
    server: host,
    port,
    tls,
    path: ssPath,
    ss_uri: ssUri,
    clash_yaml: clashYaml,
    singbox_outbound: singboxOutbound,
  };
}

export async function handleSsWsExit(request: Request, env: CfExitEnv): Promise<Response> {
  const password = resolveSsPassword(env);
  if (!password) {
    return new Response("Shadowsocks password not configured", { status: 503 });
  }
  if ((request.headers.get("upgrade") ?? "").toLowerCase() !== "websocket") {
    // Camouflage: return 404/426 without leaking SS existence to plain HTTP probers
    return new Response("Not Found", { status: 404 });
  }

  const pair = new WebSocketPair();
  const [clientWs, serverWs] = Object.values(pair);
  serverWs.accept();

  const masterKey = evpBytesToKey(password, SS_KEY_LEN);
  const decoder = new SsAeadDecoder(masterKey);
  const encoder = new SsAeadEncoder(masterKey);
  const policy = parseOutboundPolicy(env);

  let closing = false;
  let dialed = false;
  let headerAccum: Uint8Array = new Uint8Array(0);
  let tcpSocket: Socket | null = null;
  let tcpWriter: WritableStreamDefaultWriter<Uint8Array> | null = null;
  let pendingUpstream: Uint8Array[] = [];
  let ingestChain: Promise<void> = Promise.resolve();

  const cleanup = (code = 1000, reason = "closed") => {
    if (closing) return;
    closing = true;
    try {
      tcpWriter?.close().catch(() => {});
    } catch {
      // ignore
    }
    try {
      tcpSocket?.close().catch(() => {});
    } catch {
      // ignore
    }
    try {
      serverWs.close(code, reason);
    } catch {
      // ignore
    }
  };

  const startRemoteDial = async (host: string, port: number, initialPayload: Uint8Array) => {
    const dial = await dialOutboundTcp(host, port, policy);
    if (!dial.ok || closing) {
      if (dial.ok) {
        dial.socket.close().catch(() => {});
      }
      cleanup(1000, "dial failed");
      return;
    }

    tcpSocket = dial.socket;
    tcpWriter = dial.socket.writable.getWriter();

    try {
      if (initialPayload.length > 0) {
        await tcpWriter.write(initialPayload);
      }
      for (const chunk of pendingUpstream) {
        await tcpWriter.write(chunk);
      }
      pendingUpstream = [];
    } catch {
      cleanup(1011, "tcp write error");
      return;
    }

    // Pump remote TCP -> Shadowsocks AEAD -> WebSocket
    const reader = dial.socket.readable.getReader();
    try {
      while (!closing) {
        const { value, done } = await reader.read();
        if (done) break;
        if (value && value.length > 0) {
          const bytes = value instanceof Uint8Array ? value : new Uint8Array(value);
          const encrypted = await encoder.encode(bytes);
          if (!closing) {
            serverWs.send(encrypted);
          }
        }
      }
    } catch {
      // Remote socket reset
    } finally {
      try {
        reader.releaseLock();
      } catch {
        // ignore
      }
      cleanup(1000, "eof");
    }
  };

  const processIncoming = async (raw: Uint8Array) => {
    if (closing) return;
    let decryptedChunks: Uint8Array[];
    try {
      decryptedChunks = await decoder.feed(raw);
    } catch {
      // AEAD failure (wrong password or active probe) -> silently drop connection
      cleanup(1002, "protocol error");
      return;
    }

    for (const plain of decryptedChunks) {
      if (closing) return;
      if (!dialed) {
        headerAccum = headerAccum.length === 0 ? plain : concatBytes(headerAccum, plain);
        let parsed: { host: string; port: number; consumed: number } | null;
        try {
          parsed = tryParseSocks5Address(headerAccum);
        } catch {
          cleanup(1002, "invalid address");
          return;
        }
        if (!parsed) continue;

        dialed = true;
        const earlyPayload = headerAccum.slice(parsed.consumed);
        headerAccum = new Uint8Array(0);
        void startRemoteDial(parsed.host, parsed.port, earlyPayload);
      } else if (tcpWriter) {
        try {
          await tcpWriter.write(plain);
        } catch {
          cleanup(1011, "tcp write error");
          return;
        }
      } else {
        pendingUpstream.push(plain);
      }
    }
  };

  serverWs.addEventListener("message", (event) => {
    if (closing) return;
    let bytes: Uint8Array;
    if (event.data instanceof ArrayBuffer) {
      bytes = new Uint8Array(event.data);
    } else if (typeof event.data === "string") {
      bytes = ENC.encode(event.data);
    } else {
      return;
    }
    ingestChain = ingestChain.then(() => processIncoming(bytes));
  });

  serverWs.addEventListener("close", () => cleanup(1000, "client closed"));
  serverWs.addEventListener("error", () => cleanup(1011, "ws error"));

  return new Response(null, { status: 101, webSocket: clientWs });
}
