/**
 * Pure TypeScript, zero-dependency BLAKE3 implementation (standard hash, deriveKey, and XOF).
 * Byte-for-byte compatible with Rust `blake3` crate across arbitrary input lengths.
 */

const IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

const MSG_PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

const BLOCK_LEN = 64;
const CHUNK_LEN = 1024;

const FLAG_CHUNK_START = 1 << 0;
const FLAG_CHUNK_END = 1 << 1;
const FLAG_PARENT = 1 << 2;
const FLAG_ROOT = 1 << 3;
const FLAG_DERIVE_KEY_CONTEXT = 1 << 5;
const FLAG_DERIVE_KEY_MATERIAL = 1 << 6;

function rotr(x: number, n: number): number {
  return ((x >>> n) | (x << (32 - n))) >>> 0;
}

function g(s: Uint32Array, a: number, b: number, c: number, d: number, mx: number, my: number): void {
  s[a] = (s[a] + s[b] + mx) >>> 0;
  s[d] = rotr(s[d] ^ s[a], 16);
  s[c] = (s[c] + s[d]) >>> 0;
  s[b] = rotr(s[b] ^ s[c], 12);
  s[a] = (s[a] + s[b] + my) >>> 0;
  s[d] = rotr(s[d] ^ s[a], 8);
  s[c] = (s[c] + s[d]) >>> 0;
  s[b] = rotr(s[b] ^ s[c], 7);
}

function round(s: Uint32Array, m: Uint32Array): void {
  g(s, 0, 4, 8, 12, m[0], m[1]);
  g(s, 1, 5, 9, 13, m[2], m[3]);
  g(s, 2, 6, 10, 14, m[4], m[5]);
  g(s, 3, 7, 11, 15, m[6], m[7]);
  g(s, 0, 5, 10, 15, m[8], m[9]);
  g(s, 1, 6, 11, 12, m[10], m[11]);
  g(s, 2, 7, 8, 13, m[12], m[13]);
  g(s, 3, 4, 9, 14, m[14], m[15]);
}

function compress(
  cv: Uint32Array,
  blockWords: Uint32Array,
  counter: bigint,
  blockLen: number,
  flags: number,
): Uint32Array {
  const s = new Uint32Array(16);
  s.set(cv.subarray(0, 8), 0);
  s[8] = IV[0];
  s[9] = IV[1];
  s[10] = IV[2];
  s[11] = IV[3];
  s[12] = Number(counter & 0xffffffffn) >>> 0;
  s[13] = Number((counter >> 32n) & 0xffffffffn) >>> 0;
  s[14] = blockLen >>> 0;
  s[15] = flags >>> 0;

  let m = new Uint32Array(blockWords);
  for (let r = 0; r < 7; r++) {
    round(s, m);
    if (r < 6) {
      const next = new Uint32Array(16);
      for (let i = 0; i < 16; i++) next[i] = m[MSG_PERM[i]];
      m = next;
    }
  }
  for (let i = 0; i < 8; i++) {
    s[i] = (s[i] ^ s[i + 8]) >>> 0;
    s[i + 8] = (s[i + 8] ^ cv[i]) >>> 0;
  }
  return s;
}

function wordsFromLEBytes(bytes: Uint8Array): Uint32Array {
  const count = bytes.length >>> 2;
  const words = new Uint32Array(count);
  for (let i = 0; i < count; i++) {
    const b = i * 4;
    words[i] =
      (bytes[b] | (bytes[b + 1] << 8) | (bytes[b + 2] << 16) | (bytes[b + 3] << 24)) >>> 0;
  }
  return words;
}

interface Output {
  inputCV: Uint32Array;
  blockWords: Uint32Array;
  counter: bigint;
  blockLen: number;
  flags: number;
}

function outputCV(out: Output): Uint32Array {
  return compress(out.inputCV, out.blockWords, out.counter, out.blockLen, out.flags).slice(0, 8);
}

function rootOutputBytes(out: Output, length: number): Uint8Array {
  const result = new Uint8Array(length);
  let pos = 0;
  let outBlockCounter = 0n;
  while (pos < length) {
    const words = compress(
      out.inputCV,
      out.blockWords,
      outBlockCounter,
      out.blockLen,
      out.flags | FLAG_ROOT,
    );
    for (let i = 0; i < 16 && pos < length; i++) {
      const w = words[i];
      if (pos < length) result[pos++] = w & 0xff;
      if (pos < length) result[pos++] = (w >>> 8) & 0xff;
      if (pos < length) result[pos++] = (w >>> 16) & 0xff;
      if (pos < length) result[pos++] = (w >>> 24) & 0xff;
    }
    outBlockCounter += 1n;
  }
  return result;
}

class ChunkState {
  cv: Uint32Array;
  chunkCounter: bigint;
  block = new Uint8Array(BLOCK_LEN);
  blockLen = 0;
  blocksCompressed = 0;
  flags: number;

  constructor(keyWords: Uint32Array, chunkCounter: bigint, flags: number) {
    this.cv = new Uint32Array(keyWords);
    this.chunkCounter = chunkCounter;
    this.flags = flags;
  }

  get len(): number {
    return BLOCK_LEN * this.blocksCompressed + this.blockLen;
  }

  startFlag(): number {
    return this.blocksCompressed === 0 ? FLAG_CHUNK_START : 0;
  }

  update(input: Uint8Array, offset: number, length: number): void {
    let idx = offset;
    const end = offset + length;
    while (idx < end) {
      if (this.blockLen === BLOCK_LEN) {
        const words = wordsFromLEBytes(this.block);
        this.cv = compress(
          this.cv,
          words,
          this.chunkCounter,
          BLOCK_LEN,
          this.flags | this.startFlag(),
        ).slice(0, 8);
        this.blocksCompressed += 1;
        this.block.fill(0);
        this.blockLen = 0;
      }
      const take = Math.min(BLOCK_LEN - this.blockLen, end - idx);
      this.block.set(input.subarray(idx, idx + take), this.blockLen);
      this.blockLen += take;
      idx += take;
    }
  }

  output(): Output {
    return {
      inputCV: new Uint32Array(this.cv),
      blockWords: wordsFromLEBytes(this.block),
      counter: this.chunkCounter,
      blockLen: this.blockLen,
      flags: this.flags | this.startFlag() | FLAG_CHUNK_END,
    };
  }
}

export class Blake3Hasher {
  private chunkState: ChunkState;
  private keyWords: Uint32Array;
  private cvStack: Uint32Array[] = [];
  private flags: number;

  constructor(keyWords: Uint32Array = IV, flags = 0) {
    this.keyWords = new Uint32Array(keyWords);
    this.flags = flags;
    this.chunkState = new ChunkState(this.keyWords, 0n, flags);
  }

  static newDeriveKey(context: string): Blake3Hasher {
    const ctxHasher = new Blake3Hasher(IV, FLAG_DERIVE_KEY_CONTEXT);
    ctxHasher.update(new TextEncoder().encode(context));
    const ctxKey = ctxHasher.finalize(32);
    return new Blake3Hasher(wordsFromLEBytes(ctxKey), FLAG_DERIVE_KEY_MATERIAL);
  }

  update(data: Uint8Array): this {
    let idx = 0;
    while (idx < data.length) {
      if (this.chunkState.len === CHUNK_LEN) {
        const chunkCV = outputCV(this.chunkState.output());
        const totalChunks = this.chunkState.chunkCounter + 1n;
        this.addChunkCV(chunkCV, totalChunks);
        this.chunkState = new ChunkState(this.keyWords, totalChunks, this.flags);
      }
      const want = CHUNK_LEN - this.chunkState.len;
      const take = Math.min(want, data.length - idx);
      this.chunkState.update(data, idx, take);
      idx += take;
    }
    return this;
  }

  finalize(length = 32): Uint8Array {
    let out = this.chunkState.output();
    for (let i = this.cvStack.length - 1; i >= 0; i--) {
      out = this.parentOutput(this.cvStack[i], outputCV(out));
    }
    return rootOutputBytes(out, length);
  }

  private addChunkCV(newCV: Uint32Array, totalChunks: bigint): void {
    let cv = newCV;
    let chunks = totalChunks;
    while ((chunks & 1n) === 0n) {
      const left = this.cvStack.pop()!;
      cv = outputCV(this.parentOutput(left, cv));
      chunks >>= 1n;
    }
    this.cvStack.push(cv);
  }

  private parentOutput(leftCV: Uint32Array, rightCV: Uint32Array): Output {
    const blockWords = new Uint32Array(16);
    blockWords.set(leftCV, 0);
    blockWords.set(rightCV, 8);
    return {
      inputCV: this.keyWords,
      blockWords,
      counter: 0n,
      blockLen: BLOCK_LEN,
      flags: FLAG_PARENT | this.flags,
    };
  }
}

export function blake3Hash(data: Uint8Array): Uint8Array {
  return new Blake3Hasher().update(data).finalize(32);
}
