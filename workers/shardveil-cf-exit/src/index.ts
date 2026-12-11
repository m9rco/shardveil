/**
 * ShardVeil Dual-Entry Cloudflare Workers + R2 Serverless Exit (`1A + 1B`).
 *
 * - Entry 1A (`/<S3_BUCKET>/...`, AWS4-HMAC-SHA256 SigV4):
 *   Full path-style S3 REST gateway backed by R2 (`env.BUCKET`) + SQLite `ProxyExitDO`:
 *   unmodified `shardveil proxy-client` connects with `--mode direct --no-encrypt`.
 *   `PUT .../proxy-c2s/.idex` wakes `ProxyExitDO` instantly; `GET .../proxy-s2c/.idex`
 *   long-polls up to `LONG_POLL_MS` (default 15s) for near-zero latency and ~5.7k req/day idle!
 *
 * - Entry 1B (`<WS_PATH>`, default `/ws`, Bearer token):
 *   Stateless per-connection WebSocket <-> `cloudflare:sockets` direct TCP exit (30-80ms RTT,
 *   zero Durable Object needed, 100k free TCP streams/day).
 */

import { CfExitEnv, ProxyExitDO } from "./r2_exit_do";
import { deriveWorkerIdentity } from "./shardveil";
import { constantTimeEqualStrings, verifySigV4Request } from "./sigv4";
import { buildSsClientConfigs, handleSsWsExit, resolveSsPassword } from "./ss_ws_exit";
import { handleWsExit } from "./ws_exit";

export { ProxyExitDO };

const DEC = new TextDecoder();

function xmlEscape(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function s3Error(status: number, code: string, message: string): Response {
  const xml = `<?xml version="1.0" encoding="UTF-8"?><Error><Code>${xmlEscape(code)}</Code><Message>${xmlEscape(message)}</Message></Error>`;
  return new Response(xml, {
    status,
    headers: { "content-type": "application/xml" },
  });
}

function stripQuotes(s: string | null | undefined): string {
  return (s ?? "").trim().replace(/^W\//i, "").replace(/^"+|"+$/g, "");
}

function parseDeleteKeysFromXml(xml: string): string[] {
  const keys: string[] = [];
  const re = /<Key>([\s\S]*?)<\/Key>/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(xml)) !== null) {
    const raw = m[1]
      .replace(/&lt;/g, "<")
      .replace(/&gt;/g, ">")
      .replace(/&quot;/g, '"')
      .replace(/&apos;/g, "'")
      .replace(/&amp;/g, "&");
    if (raw) keys.push(raw);
  }
  return keys;
}

function parseBucketAndKey(pathname: string): { bucket: string; key: string } | null {
  const trimmed = pathname.replace(/^\/+/, "");
  if (!trimmed) return null;
  const slash = trimmed.indexOf("/");
  if (slash < 0) {
    return { bucket: decodeURIComponent(trimmed), key: "" };
  }
  const bucket = decodeURIComponent(trimmed.slice(0, slash));
  const rawKey = trimmed.slice(slash + 1);
  const key = rawKey
    .split("/")
    .map((seg) => {
      try {
        return decodeURIComponent(seg);
      } catch {
        return seg;
      }
    })
    .join("/");
  return { bucket, key };
}

function detectProxyDirection(
  key: string,
  baseNamespace: string,
): { dir: "c2s" | "s2c"; c2sNs: string; s2cNs: string } | null {
  const base = baseNamespace.replace(/^\/+|\/+$/g, "");
  const c2sNs = base ? `${base}/proxy-c2s` : "proxy-c2s";
  const s2cNs = base ? `${base}/proxy-s2c` : "proxy-s2c";
  if (key === `${c2sNs}/.idex`) {
    return { dir: "c2s", c2sNs, s2cNs };
  }
  if (key === `${s2cNs}/.idex`) {
    return { dir: "s2c", c2sNs, s2cNs };
  }
  return null;
}

function camouflagePage(title: string): Response {
  const safe = xmlEscape(title);
  const html = `<!doctype html><html><head><meta charset="utf-8"><title>${safe}</title></head><body style="font-family:system-ui,sans-serif;max-width:600px;margin:80px auto;color:#334155"><h2>${safe}</h2><p>Status: Operational</p></body></html>`;
  return new Response(html, {
    status: 200,
    headers: { "content-type": "text/html; charset=utf-8" },
  });
}

async function handleIdentityEndpoint(request: Request, env: CfExitEnv): Promise<Response> {
  const expectedToken = (env.WORKER_TOKEN || env.S3_SECRET_KEY || "").trim();
  const auth = request.headers.get("authorization") ?? "";
  const provided = auth.toLowerCase().startsWith("bearer ")
    ? auth.slice(7).trim()
    : (request.headers.get("x-shardveil-token") ?? "").trim();

  if (!expectedToken || !provided || !constantTimeEqualStrings(provided, expectedToken)) {
    return new Response("Forbidden", { status: 403 });
  }
  const seed = env.WORKER_MASTER_SEED_B64?.trim();
  if (!seed) {
    return Response.json({ error: "WORKER_MASTER_SEED_B64 not configured" }, { status: 503 });
  }
  const workerId = await deriveWorkerIdentity(seed);
  return Response.json({
    public_line: workerId.publicIdentity.publicLine,
    fingerprint: workerId.publicIdentity.fingerprint,
    s3_bucket: env.S3_BUCKET || "shardveil-r2",
    s3_region: env.S3_REGION || "auto",
    channel_id: env.CHANNEL_ID || "cf-exit",
    channel_namespace: env.CHANNEL_NAMESPACE || "",
    ws_path: env.WS_PATH || "/ws",
    client_peer_configured: Boolean(env.CLIENT_PEER_IDENTITY?.trim()),
  });
}

async function handleSsConfigEndpoint(request: Request, env: CfExitEnv): Promise<Response> {
  const expectedToken = (env.WORKER_TOKEN || env.S3_SECRET_KEY || "").trim();
  const auth = request.headers.get("authorization") ?? "";
  const provided = auth.toLowerCase().startsWith("bearer ")
    ? auth.slice(7).trim()
    : (request.headers.get("x-shardveil-token") ?? "").trim();

  if (!expectedToken || !provided || !constantTimeEqualStrings(provided, expectedToken)) {
    return new Response("Forbidden", { status: 403 });
  }
  const ssPassword = resolveSsPassword(env);
  if (!ssPassword) {
    return Response.json({ error: "SS_PASSWORD / WORKER_TOKEN not configured" }, { status: 503 });
  }
  const url = new URL(request.url);
  const tls = url.protocol === "https:";
  const port = url.port ? Number(url.port) : tls ? 443 : 80;
  const ssPath = (env.SS_WS_PATH || "/ss").trim();
  return Response.json(buildSsClientConfigs(url.hostname, port, tls, ssPath, ssPassword));
}

export default {
  async fetch(request: Request, env: CfExitEnv, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);
    const wsPath = (env.WS_PATH || "/ws").trim();
    const ssWsPath = (env.SS_WS_PATH || "/ss").trim();

    // Health check
    if (url.pathname === "/_shardveil/healthz") {
      return Response.json({
        ok: true,
        service: "shardveil-cf-exit",
        entries: {
          "1a_s3_r2_longpoll": `/${env.S3_BUCKET || "shardveil-r2"}/`,
          "1b_ws_direct": wsPath,
          "1c_ss_ws": ssWsPath,
        },
      });
    }

    // Authenticated Worker identity & pairing metadata endpoint
    if (url.pathname === "/_shardveil/identity") {
      return handleIdentityEndpoint(request, env);
    }

    // Authenticated Shadowsocks-over-WS (Entry 1C) client config & SIP002/SIP003 URI export
    if (url.pathname === "/_shardveil/ss-config") {
      return handleSsConfigEndpoint(request, env);
    }

    // Entry 1B: Direct Stateless WebSocket Exit (`/ws`)
    if (url.pathname === wsPath) {
      return handleWsExit(request, env);
    }

    // Entry 1C: Standard Shadowsocks AEAD (`aes-256-gcm`) over WebSocket (`/ss`, v2ray-plugin compatible)
    if (url.pathname === ssWsPath) {
      return handleSsWsExit(request, env);
    }

    // Camouflage homepage for unauthenticated browser visits to `/`
    if (url.pathname === "/" && !request.headers.has("authorization")) {
      return camouflagePage(env.CAMOUFLAGE_TITLE || "Edge Telemetry Storage");
    }

    // Entry 1A: SigV4-Authenticated Path-Style S3 Gateway backed by Cloudflare R2 + ProxyExitDO
    const accessKey = env.S3_ACCESS_KEY?.trim();
    const secretKey = env.S3_SECRET_KEY?.trim();
    if (!accessKey || !secretKey) {
      return s3Error(503, "ServiceUnavailable", "S3_ACCESS_KEY / S3_SECRET_KEY not configured");
    }

    const bodyBytes =
      request.method === "PUT" || request.method === "POST"
        ? new Uint8Array(await request.arrayBuffer())
        : new Uint8Array(0);

    const sigCheck = await verifySigV4Request(request, bodyBytes, accessKey, secretKey);
    if (!sigCheck.ok) {
      return s3Error(403, "AccessDenied", sigCheck.error ?? "SignatureDoesNotMatch");
    }

    const parsed = parseBucketAndKey(url.pathname);
    const configuredBucket = (env.S3_BUCKET || "shardveil-r2").trim();
    if (!parsed || parsed.bucket !== configuredBucket) {
      return s3Error(404, "NoSuchBucket", `Bucket '${parsed?.bucket ?? ""}' does not exist`);
    }

    const { key } = parsed;
    const method = request.method.toUpperCase();

    // Bucket-level operations (`HEAD /bucket`, `PUT /bucket`, `GET /bucket?list-type=2`, `POST /bucket?delete=`)
    if (!key) {
      if (method === "HEAD" || method === "PUT") {
        return new Response(null, { status: 200 });
      }
      if (method === "POST" && url.searchParams.has("delete")) {
        const keys = parseDeleteKeysFromXml(DEC.decode(bodyBytes));
        if (keys.length > 0) {
          await env.BUCKET.delete(keys);
        }
        const deletedXml = keys
          .map((k) => `<Deleted><Key>${xmlEscape(k)}</Key></Deleted>`)
          .join("");
        return new Response(
          `<?xml version="1.0" encoding="UTF-8"?><DeleteResult>${deletedXml}</DeleteResult>`,
          { status: 200, headers: { "content-type": "application/xml" } },
        );
      }
      if (method === "GET") {
        const prefix = url.searchParams.get("prefix") ?? undefined;
        const delimiter = url.searchParams.get("delimiter") ?? undefined;
        const limit = Math.min(Number(url.searchParams.get("max-keys") ?? "1000") || 1000, 1000);
        const cursor = url.searchParams.get("continuation-token") ?? undefined;
        const listed = await env.BUCKET.list({ prefix, delimiter, limit, cursor });
        const contentsXml = listed.objects
          .map(
            (o) =>
              `<Contents><Key>${xmlEscape(o.key)}</Key><LastModified>${o.uploaded.toISOString()}</LastModified><ETag>&quot;${xmlEscape(stripQuotes(o.etag))}&quot;</ETag><Size>${o.size}</Size></Contents>`,
          )
          .join("");
        const prefixesXml = listed.delimitedPrefixes
          .map((p) => `<CommonPrefixes><Prefix>${xmlEscape(p)}</Prefix></CommonPrefixes>`)
          .join("");
        const truncXml = listed.truncated
          ? `<IsTruncated>true</IsTruncated><NextContinuationToken>${xmlEscape(listed.cursor)}</NextContinuationToken>`
          : `<IsTruncated>false</IsTruncated>`;
        const xml = `<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><Name>${xmlEscape(configuredBucket)}</Name><KeyCount>${listed.objects.length}</KeyCount>${truncXml}${contentsXml}${prefixesXml}</ListBucketResult>`;
        return new Response(xml, {
          status: 200,
          headers: { "content-type": "application/xml" },
        });
      }
      return s3Error(405, "MethodNotAllowed", `Unsupported bucket method ${method}`);
    }

    // Object-level operations
    const baseNs = (env.CHANNEL_NAMESPACE || "").trim();
    const proxyDir = detectProxyDirection(key, baseNs);
    const channelId = (env.CHANNEL_ID || "cf-exit").trim();

    if (method === "PUT") {
      // S3 conditional CAS preconditions (`If-None-Match: *` and `If-Match: "<etag>"`)
      const ifNoneMatch = request.headers.get("if-none-match");
      const ifMatch = request.headers.get("if-match");
      if (ifNoneMatch === "*") {
        const existing = await env.BUCKET.head(key);
        if (existing) {
          return s3Error(412, "PreconditionFailed", "Object already exists");
        }
      } else if (ifMatch) {
        const existing = await env.BUCKET.head(key);
        if (!existing || stripQuotes(existing.etag) !== stripQuotes(ifMatch)) {
          return s3Error(412, "PreconditionFailed", "ETag precondition failed");
        }
      }

      const contentType = request.headers.get("content-type") || "application/octet-stream";
      const stored = await env.BUCKET.put(key, bodyBytes, {
        httpMetadata: { contentType },
      });
      const etag = stored ? stripQuotes(stored.etag) : "";

      // Entry 1A instant wake-up: when client commits `proxy-c2s/.idex`, trigger `ProxyExitDO` directly!
      if (proxyDir && proxyDir.dir === "c2s") {
        const doId = env.PROXY_EXIT.idFromName(channelId);
        const stub = env.PROXY_EXIT.get(doId);
        ctx.waitUntil(stub.onClientIdexCommitted(key, proxyDir.c2sNs, proxyDir.s2cNs));
      }

      return new Response(null, {
        status: 200,
        headers: { etag: `"${etag}"` },
      });
    }

    if (method === "GET") {
      const ifNoneMatch = request.headers.get("if-none-match");

      // Entry 1A Long-Poll optimization on `GET .../proxy-s2c/.idex`.
      // Only long-poll when `If-None-Match` is present (client already initialized its cursor via
      // `inspect_idex()` and is waiting for the next commit); unconditional startup probes return
      // immediately so a brand-new `proxy-client` never swallows epoch 1 during `inspect_idex()`.
      if (proxyDir && proxyDir.dir === "s2c") {
        const longPollMs = Math.max(0, Number(env.LONG_POLL_MS ?? "15000") || 0);
        const effectiveLongPollMs = ifNoneMatch ? longPollMs : 0;
        const doId = env.PROXY_EXIT.idFromName(channelId);
        const stub = env.PROXY_EXIT.get(doId);
        const result = await stub.waitForS2cIdex(key, ifNoneMatch, effectiveLongPollMs);
        if (result.status === 404) {
          return s3Error(404, "NoSuchKey", `Key '${key}' not found`);
        }
        if (result.status === 304) {
          return new Response(null, { status: 304 });
        }
        return new Response(result.body ?? null, {
          status: 200,
          headers: {
            "content-type": "application/octet-stream",
            etag: `"${stripQuotes(result.etag)}"`,
          },
        });
      }

      const obj = await env.BUCKET.get(key);
      if (!obj) {
        return s3Error(404, "NoSuchKey", `Key '${key}' not found`);
      }
      const etag = stripQuotes(obj.etag);
      if (ifNoneMatch && stripQuotes(ifNoneMatch) === etag) {
        return new Response(null, { status: 304, headers: { etag: `"${etag}"` } });
      }
      return new Response(obj.body, {
        status: 200,
        headers: {
          "content-type": obj.httpMetadata?.contentType || "application/octet-stream",
          etag: `"${etag}"`,
        },
      });
    }

    if (method === "HEAD") {
      const head = await env.BUCKET.head(key);
      if (!head) {
        return s3Error(404, "NoSuchKey", `Key '${key}' not found`);
      }
      return new Response(null, {
        status: 200,
        headers: {
          "content-type": head.httpMetadata?.contentType || "application/octet-stream",
          "content-length": String(head.size),
          etag: `"${stripQuotes(head.etag)}"`,
        },
      });
    }

    if (method === "DELETE") {
      await env.BUCKET.delete(key);
      return new Response(null, { status: 204 });
    }

    return s3Error(405, "MethodNotAllowed", `Unsupported method ${method}`);
  },
};
