/**
 * Entry 1A: Cloudflare Durable Object (`ProxyExitDO`) — R2-Backed Serverless ShardVeil Proxy Exit.
 *
 * Works with UNMODIFIED `shardveil proxy-client` speaking standard S3 REST (`direct 1+0+0`, `--no-encrypt`):
 * - Woken instantaneously when the Worker intercepts `PUT .../proxy-c2s/.idex` (zero Queues cost!).
 * - Holds Long-Poll waiters on `GET .../proxy-s2c/.idex` (`If-None-Match`) up to `LONG_POLL_MS`
 *   so responses arrive with 0ms polling delay while keeping 24x7 idle requests ~5.7k/day (Free Plan!).
 * - Multiplexes outbound `cloudflare:sockets` TCP streams (`OP_PROXY_OPEN`, `OP_DATA`, `OP_CLOSE`),
 *   batches replies every 20ms, commits single-object shards + `SV5MP` `.idex` to R2 (`env.BUCKET`),
 *   and auto-prunes evicted epochs so R2 stays strictly bounded (`<= 10` objects).
 */

import { DurableObject } from "cloudflare:workers";
import { blake3Hash } from "./blake3";
import { dialOutboundTcp, EnvPolicyVars, parseOutboundPolicy } from "./outbound";
import {
  BUILTIN_CODEBOOK_ID,
  computeSingleShardRootHash,
  decodeOpenTarget,
  decodePlaintextIdex,
  decodeProxyBatch,
  deriveBuiltinObjectKey,
  deriveChannelRootKey,
  deriveEpochScheduleKey,
  deriveWorkerIdentity,
  encodeOpenAck,
  encodePlaintextSv5mpIdex,
  encodeProxyBatch,
  EpochCommitJson,
  IDEX_RING_WINDOW_MAX,
  IdexDocumentJson,
  MESSAGE_KIND_TUNNEL_DATA,
  OP_CLOSE,
  OP_DATA,
  OP_PROXY_OPEN,
  OP_PROXY_OPEN_ACK,
  openPlaintextU5sv1,
  parsePublicIdentityLine,
  ProxyFrame,
  PublicIdentity,
  sealPlaintextU5sv1,
  STATUS_OK,
  WorkerIdentity,
} from "./shardveil";
import { constantTimeEqual } from "./sigv4";

export interface CfExitEnv extends EnvPolicyVars {
  BUCKET: R2Bucket;
  PROXY_EXIT: DurableObjectNamespace<ProxyExitDO>;
  S3_BUCKET?: string;
  S3_REGION?: string;
  S3_ACCESS_KEY?: string;
  S3_SECRET_KEY?: string;
  WORKER_TOKEN?: string;
  WORKER_MASTER_SEED_B64?: string;
  CLIENT_PEER_IDENTITY?: string;
  CHANNEL_ID?: string;
  CHANNEL_NAMESPACE?: string;
  LONG_POLL_MS?: string;
  WS_PATH?: string;
  SS_WS_PATH?: string;
  SS_PASSWORD?: string;
  CAMOUFLAGE_TITLE?: string;
}

interface ActiveStream {
  socket: Socket;
  writer: WritableStreamDefaultWriter<Uint8Array>;
  closed: boolean;
}

const COALESCE_MS = 20;
const MAX_BATCH_BYTES = 160 * 1024;

function stripEtagQuotes(etag: string | null | undefined): string {
  return (etag ?? "").trim().replace(/^W\//i, "").replace(/^"+|"+$/g, "");
}

export class ProxyExitDO extends DurableObject<CfExitEnv> {
  private identityPromise: Promise<{
    workerId: WorkerIdentity;
    clientPeer: PublicIdentity;
    channelRootKey: Uint8Array;
    channelId: string;
  }> | null = null;

  private lastProcessedC2sEpoch = 0;
  private hydratedC2sEpoch = false;
  private streams = new Map<number, ActiveStream>();

  private s2cNs = "proxy-s2c";
  private s2cIdexKey = "proxy-s2c/.idex";
  private s2cDoc: IdexDocumentJson | null = null;
  private s2cRawBytes: Uint8Array | null = null;
  private s2cEtag: string | null = null;

  private pendingS2cFrames: ProxyFrame[] = [];
  private pendingS2cBytes = 0;
  private flushTimer: ReturnType<typeof setTimeout> | null = null;
  private flushChain: Promise<void> = Promise.resolve();
  private ingestChain: Promise<void> = Promise.resolve();

  private longPollWaiters = new Set<() => void>();

  private async getCryptoContext() {
    if (!this.identityPromise) {
      this.identityPromise = (async () => {
        const seed = this.env.WORKER_MASTER_SEED_B64?.trim();
        if (!seed) {
          throw new Error("WORKER_MASTER_SEED_B64 secret is not configured");
        }
        const clientLine = this.env.CLIENT_PEER_IDENTITY?.trim();
        if (!clientLine) {
          throw new Error(
            "CLIENT_PEER_IDENTITY is not configured (set to your `shardveil fingerprint` Public Line)",
          );
        }
        const channelId = this.env.CHANNEL_ID?.trim() || "cf-exit";
        const workerId = await deriveWorkerIdentity(seed);
        const clientPeer = await parsePublicIdentityLine(clientLine);
        const channelRootKey = await deriveChannelRootKey(workerId, clientPeer, channelId);
        return { workerId, clientPeer, channelRootKey, channelId };
      })();
    }
    return this.identityPromise;
  }

  /**
   * Called by the Worker immediately after `PUT .../proxy-c2s/.idex` lands in R2.
   * Serializes ingestion and dispatches frames to outbound TCP streams.
   */
  async onClientIdexCommitted(c2sIdexKey: string, c2sNs: string, s2cNs: string): Promise<void> {
    this.s2cNs = s2cNs;
    this.s2cIdexKey = s2cNs ? `${s2cNs}/.idex` : ".idex";

    this.ingestChain = this.ingestChain
      .then(() => this.processC2sIdex(c2sIdexKey, c2sNs))
      .catch((err) => {
        console.error("[ProxyExitDO] ingest error:", err);
      });
    await this.ingestChain;
  }

  /**
   * Long-Poll handler for Entry 1A `GET .../proxy-s2c/.idex`.
   * Returns immediately when a newer `.idex` exists, or sleeps up to `timeoutMs` until flushed.
   */
  async waitForS2cIdex(
    s2cIdexKey: string,
    ifNoneMatch: string | null,
    timeoutMs: number,
  ): Promise<{ status: number; etag?: string; body?: Uint8Array }> {
    this.s2cIdexKey = s2cIdexKey;
    const wantChangeFrom = stripEtagQuotes(ifNoneMatch);

    const checkCurrent = async (): Promise<{
      status: number;
      etag?: string;
      body?: Uint8Array;
    }> => {
      // Fast path from DO memory if populated for this key
      if (this.s2cRawBytes && this.s2cEtag) {
        if (wantChangeFrom && stripEtagQuotes(this.s2cEtag) === wantChangeFrom) {
          return { status: 304 };
        }
        return { status: 200, etag: this.s2cEtag, body: this.s2cRawBytes };
      }

      const obj = await this.env.BUCKET.get(s2cIdexKey);
      if (!obj) return { status: 404 };
      const etag = stripEtagQuotes(obj.etag);
      const body = new Uint8Array(await obj.arrayBuffer());
      this.s2cEtag = etag;
      this.s2cRawBytes = body;
      try {
        this.s2cDoc = decodePlaintextIdex(body);
      } catch {
        // Ignore non-plaintext legacy .idex during hydration
      }
      if (wantChangeFrom && etag === wantChangeFrom) {
        return { status: 304 };
      }
      return { status: 200, etag, body };
    };

    const first = await checkCurrent();
    if (first.status === 200 || timeoutMs <= 0) {
      return first;
    }

    // Hold request until `flushS2cBatch()` signals a new `.idex` or timeout elapses
    const clampedMs = Math.min(Math.max(timeoutMs, 100), 25_000);
    await new Promise<void>((resolve) => {
      let done = false;
      const wake = () => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        this.longPollWaiters.delete(wake);
        resolve();
      };
      const timer = setTimeout(wake, clampedMs);
      this.longPollWaiters.add(wake);
    });

    return checkCurrent();
  }

  private notifyLongPollWaiters(): void {
    const waiters = Array.from(this.longPollWaiters);
    this.longPollWaiters.clear();
    for (const wake of waiters) {
      try {
        wake();
      } catch {
        // ignore
      }
    }
  }

  private async processC2sIdex(c2sIdexKey: string, c2sNs: string): Promise<void> {
    const ctx = await this.getCryptoContext();
    const idexObj = await this.env.BUCKET.get(c2sIdexKey);
    if (!idexObj) return;

    const rawIdex = new Uint8Array(await idexObj.arrayBuffer());
    const doc = decodePlaintextIdex(rawIdex);

    if (!this.hydratedC2sEpoch) {
      const saved = await this.ctx.storage.get<number>("last_c2s_epoch");
      if (typeof saved === "number" && saved > 0) {
        this.lastProcessedC2sEpoch = saved;
      }
      this.hydratedC2sEpoch = true;
    }

    // Handle fresh client restart (e.g., epoch reset to 1)
    if (doc.current.epoch < this.lastProcessedC2sEpoch) {
      this.resetAllStreams();
      this.lastProcessedC2sEpoch = 0;
      await this.ctx.storage.put("last_c2s_epoch", 0);
    }

    const commits: EpochCommitJson[] = [];
    for (const c of doc.history) {
      if (c.epoch > this.lastProcessedC2sEpoch) commits.push(c);
    }
    if (doc.current.epoch > this.lastProcessedC2sEpoch) {
      commits.push(doc.current);
    }
    commits.sort((a, b) => a.epoch - b.epoch);

    for (const commit of commits) {
      if (commit.encryption !== "none") {
        throw new Error(
          `Entry 1A Worker expects '--no-encrypt' (got encryption=${commit.encryption ?? "u5sv1"})`,
        );
      }
      if (
        commit.geometry.real_shards !== 1 ||
        commit.geometry.rs_parity_shards !== 0 ||
        commit.geometry.decoy_shards !== 0
      ) {
        throw new Error(
          `Entry 1A Worker expects '--mode direct' (1+0+0); got ${commit.geometry.real_shards}+${commit.geometry.rs_parity_shards}+${commit.geometry.decoy_shards}`,
        );
      }

      const envId = new Uint8Array(commit.envelope_id);
      const mixSalt = new Uint8Array(commit.mix_salt);
      const schedKey = deriveEpochScheduleKey(
        ctx.channelRootKey,
        ctx.channelId,
        commit.epoch,
        envId,
        mixSalt,
      );
      const { key: shardKey } = deriveBuiltinObjectKey(schedKey, c2sNs, commit.epoch, 0);
      const shardObj = await this.env.BUCKET.get(shardKey);
      if (!shardObj) {
        console.warn(`[ProxyExitDO] missing c2s shard '${shardKey}' for epoch ${commit.epoch}`);
        continue;
      }

      const shardBytes = new Uint8Array(await shardObj.arrayBuffer());
      const actualRoot = computeSingleShardRootHash(shardBytes);
      const expectedRoot = new Uint8Array(commit.shard_root_hash);
      if (!constantTimeEqual(actualRoot, expectedRoot)) {
        throw new Error(`c2s shard root hash mismatch at epoch ${commit.epoch}`);
      }

      const msg = await openPlaintextU5sv1(ctx.clientPeer.ed25519Pub, shardBytes);
      this.lastProcessedC2sEpoch = Math.max(this.lastProcessedC2sEpoch, commit.epoch);
      await this.ctx.storage.put("last_c2s_epoch", this.lastProcessedC2sEpoch);

      if (msg.kind !== MESSAGE_KIND_TUNNEL_DATA) continue;
      const frames = decodeProxyBatch(msg.body);
      for (const frame of frames) {
        this.dispatchClientFrame(frame);
      }
    }
  }

  private dispatchClientFrame(frame: ProxyFrame): void {
    if (frame.op === OP_PROXY_OPEN) {
      this.ctx.waitUntil(this.handleOpenStream(frame.streamId, frame.payload));
    } else if (frame.op === OP_DATA) {
      const st = this.streams.get(frame.streamId);
      if (st && !st.closed) {
        st.writer.write(frame.payload).catch(() => {
          this.closeStream(frame.streamId, true);
        });
      }
    } else if (frame.op === OP_CLOSE) {
      this.closeStream(frame.streamId, false);
    }
  }

  private async handleOpenStream(streamId: number, payload: Uint8Array): Promise<void> {
    let target: { host: string; port: number };
    try {
      target = decodeOpenTarget(payload);
    } catch (err) {
      this.enqueueS2cFrame({
        op: OP_PROXY_OPEN_ACK,
        streamId,
        payload: encodeOpenAck(0x01, String(err)),
      });
      return;
    }

    const policy = parseOutboundPolicy(this.env);
    const dial = await dialOutboundTcp(target.host, target.port, policy);
    if (!dial.ok) {
      this.enqueueS2cFrame({
        op: OP_PROXY_OPEN_ACK,
        streamId,
        payload: encodeOpenAck(dial.status, dial.reason),
      });
      return;
    }

    const writer = dial.socket.writable.getWriter();
    const active: ActiveStream = { socket: dial.socket, writer, closed: false };
    this.streams.set(streamId, active);

    // Send immediate ACK before pumping data
    this.enqueueS2cFrame(
      {
        op: OP_PROXY_OPEN_ACK,
        streamId,
        payload: encodeOpenAck(STATUS_OK, ""),
      },
      true,
    );

    // Pump remote TCP socket -> R2 s2c batch queue
    this.ctx.waitUntil(this.pumpSocketToS2c(streamId, active));
  }

  private async pumpSocketToS2c(streamId: number, active: ActiveStream): Promise<void> {
    const reader = active.socket.readable.getReader();
    try {
      while (!active.closed) {
        const { value, done } = await reader.read();
        if (done) break;
        if (value && value.length > 0) {
          this.enqueueS2cFrame({
            op: OP_DATA,
            streamId,
            payload: value instanceof Uint8Array ? value : new Uint8Array(value),
          });
        }
      }
    } catch {
      // Remote reset or timeout
    } finally {
      try {
        reader.releaseLock();
      } catch {
        // ignore
      }
      this.closeStream(streamId, true);
    }
  }

  private closeStream(streamId: number, notifyClient: boolean): void {
    const st = this.streams.get(streamId);
    if (!st) return;
    this.streams.delete(streamId);
    if (st.closed) return;
    st.closed = true;
    try {
      st.writer.close().catch(() => {});
    } catch {
      // ignore
    }
    try {
      st.socket.close().catch(() => {});
    } catch {
      // ignore
    }
    if (notifyClient) {
      this.enqueueS2cFrame({
        op: OP_CLOSE,
        streamId,
        payload: new Uint8Array(0),
      });
    }
  }

  private resetAllStreams(): void {
    for (const id of Array.from(this.streams.keys())) {
      this.closeStream(id, false);
    }
  }

  private enqueueS2cFrame(frame: ProxyFrame, flushImmediately = false): void {
    this.pendingS2cFrames.push(frame);
    this.pendingS2cBytes += 9 + frame.payload.length;

    if (flushImmediately || this.pendingS2cBytes >= MAX_BATCH_BYTES) {
      if (this.flushTimer !== null) {
        clearTimeout(this.flushTimer);
        this.flushTimer = null;
      }
      this.scheduleFlush();
    } else if (this.flushTimer === null) {
      this.flushTimer = setTimeout(() => {
        this.flushTimer = null;
        this.scheduleFlush();
      }, COALESCE_MS);
    }
  }

  private scheduleFlush(): void {
    this.flushChain = this.flushChain
      .then(() => this.flushPendingToR2())
      .catch((err) => {
        console.error("[ProxyExitDO] s2c flush error:", err);
      });
    this.ctx.waitUntil(this.flushChain);
  }

  private async flushPendingToR2(): Promise<void> {
    if (this.pendingS2cFrames.length === 0) return;

    const frames = this.pendingS2cFrames;
    this.pendingS2cFrames = [];
    this.pendingS2cBytes = 0;

    const ctx = await this.getCryptoContext();

    // Hydrate existing s2c .idex if DO cold-started
    if (!this.s2cDoc) {
      const existing = await this.env.BUCKET.get(this.s2cIdexKey);
      if (existing) {
        const raw = new Uint8Array(await existing.arrayBuffer());
        try {
          this.s2cDoc = decodePlaintextIdex(raw);
          this.s2cRawBytes = raw;
          this.s2cEtag = stripEtagQuotes(existing.etag);
        } catch {
          this.s2cDoc = null;
        }
      }
    }

    const nextEpoch = this.s2cDoc ? this.s2cDoc.current.epoch + 1 : 1;
    const batchPayload = encodeProxyBatch(frames);
    const { envelope, envelopeId } = await sealPlaintextU5sv1(
      ctx.workerId.publicIdentity.ed25519Pub,
      nextEpoch,
      MESSAGE_KIND_TUNNEL_DATA,
      batchPayload,
    );

    const mixSalt = new Uint8Array(16);
    crypto.getRandomValues(mixSalt);
    const schedKey = deriveEpochScheduleKey(
      ctx.channelRootKey,
      ctx.channelId,
      nextEpoch,
      envelopeId,
      mixSalt,
    );
    const { key: shardKey, contentType } = deriveBuiltinObjectKey(
      schedKey,
      this.s2cNs,
      nextEpoch,
      0,
    );
    const shardRootHash = computeSingleShardRootHash(envelope);

    // 1. Write single direct object into R2
    await this.env.BUCKET.put(shardKey, envelope, {
      httpMetadata: { contentType },
    });

    // 2. Advance SV5MP .idex sliding window (max 8 prior history epochs + 1 current)
    const commit: EpochCommitJson = {
      epoch: nextEpoch,
      committed_at_ms: Date.now(),
      envelope_id: Array.from(envelopeId),
      mix_salt: Array.from(mixSalt),
      aont_len: envelope.length,
      geometry: {
        real_shards: 1,
        rs_parity_shards: 0,
        decoy_shards: 0,
        stripe_size: 16,
        min_shard_quantum: 0,
      },
      codebook_id: Array.from(BUILTIN_CODEBOOK_ID),
      shard_root_hash: Array.from(shardRootHash),
      encryption: "none",
    };

    const prevDoc = this.s2cDoc;
    const prevRaw = this.s2cRawBytes;
    let nextDoc: IdexDocumentJson;
    if (prevDoc && prevRaw) {
      const ring = [...prevDoc.history, prevDoc.current];
      if (ring.length > IDEX_RING_WINDOW_MAX) {
        ring.splice(0, ring.length - IDEX_RING_WINDOW_MAX);
      }
      ring.sort((a, b) => a.epoch - b.epoch);
      nextDoc = {
        magic: "sv5mp",
        generation: prevDoc.generation + 1,
        prev_idex_hash: Array.from(blake3Hash(prevRaw)),
        current: commit,
        history: ring,
        extensions: [],
      };
    } else {
      nextDoc = {
        magic: "sv5mp",
        generation: 1,
        prev_idex_hash: new Array(32).fill(0),
        current: commit,
        history: [],
        extensions: [],
      };
    }

    const encodedIdex = encodePlaintextSv5mpIdex(nextDoc);
    const putObj = await this.env.BUCKET.put(this.s2cIdexKey, encodedIdex, {
      httpMetadata: { contentType: "application/octet-stream" },
    });

    this.s2cDoc = nextDoc;
    this.s2cRawBytes = encodedIdex;
    this.s2cEtag = putObj ? stripEtagQuotes(putObj.etag) : String(nextEpoch);

    // 3. Immediately wake all Long-Poll `GET .../proxy-s2c/.idex` waiters!
    this.notifyLongPollWaiters();

    // 4. Auto-prune evicted s2c epochs from R2 so bucket stays strictly <= 10 objects
    if (prevDoc) {
      const retainedMin =
        nextDoc.history.length > 0 ? nextDoc.history[0].epoch : nextDoc.current.epoch;
      const toDelete: string[] = [];
      for (const old of [...prevDoc.history, prevDoc.current]) {
        if (old.epoch < retainedMin) {
          const oldSched = deriveEpochScheduleKey(
            ctx.channelRootKey,
            ctx.channelId,
            old.epoch,
            new Uint8Array(old.envelope_id),
            new Uint8Array(old.mix_salt),
          );
          const { key } = deriveBuiltinObjectKey(oldSched, this.s2cNs, old.epoch, 0);
          toDelete.push(key);
        }
      }
      if (toDelete.length > 0) {
        await this.env.BUCKET.delete(toDelete).catch(() => {});
      }
    }
  }
}
