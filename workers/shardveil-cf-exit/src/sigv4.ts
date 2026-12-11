/**
 * AWS Signature Version 4 (AWS4-HMAC-SHA256) verifier using native WebCrypto (BoringSSL).
 * Matches Rust `shardveil-core::sigv4` byte-for-byte for S3 REST requests.
 */

const SIGV4_ALGORITHM = "AWS4-HMAC-SHA256";
const S3_SERVICE = "s3";
const MAX_CLOCK_SKEW_SECS = 15 * 60;
const ENC = new TextEncoder();

export function toHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export function constantTimeEqualStrings(a: string, b: string): boolean {
  return constantTimeEqual(ENC.encode(a), ENC.encode(b));
}

export async function sha256(data: Uint8Array): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest("SHA-256", data);
  return new Uint8Array(digest);
}

export async function sha256Hex(data: Uint8Array): Promise<string> {
  return toHex(await sha256(data));
}

async function hmacSha256(key: Uint8Array, data: Uint8Array): Promise<Uint8Array> {
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    key,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", cryptoKey, data);
  return new Uint8Array(sig);
}

/** RFC 3986 URI encoding matching AWS SigV4 (unreserved: A-Z a-z 0-9 - _ . ~). */
export function awsUriEncode(input: string): string {
  const bytes = ENC.encode(input);
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    const isUnreserved =
      (b >= 0x41 && b <= 0x5a) || // A-Z
      (b >= 0x61 && b <= 0x7a) || // a-z
      (b >= 0x30 && b <= 0x39) || // 0-9
      b === 0x2d || // -
      b === 0x5f || // _
      b === 0x2e || // .
      b === 0x7e; // ~
    if (isUnreserved) {
      out += String.fromCharCode(b);
    } else {
      out += "%" + b.toString(16).toUpperCase().padStart(2, "0");
    }
  }
  return out;
}

function safeDecodeURIComponent(s: string): string {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

export function canonicalUri(rawPath: string): string {
  if (!rawPath || rawPath === "/") return "/";
  const segments = rawPath.split("/").map((seg) => awsUriEncode(safeDecodeURIComponent(seg)));
  const joined = segments.join("/");
  return joined.startsWith("/") ? joined : "/" + joined;
}

export function canonicalQueryString(rawQuery: string): string {
  if (!rawQuery) return "";
  const pairs: Array<[string, string]> = [];
  for (const part of rawQuery.split("&")) {
    if (!part) continue;
    const eq = part.indexOf("=");
    const kRaw = eq >= 0 ? part.slice(0, eq) : part;
    const vRaw = eq >= 0 ? part.slice(eq + 1) : "";
    pairs.push([
      awsUriEncode(safeDecodeURIComponent(kRaw)),
      awsUriEncode(safeDecodeURIComponent(vRaw)),
    ]);
  }
  pairs.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0));
  return pairs.map(([k, v]) => `${k}=${v}`).join("&");
}

function normalizeHeaderValue(val: string): string {
  return val.trim().replace(/[ \t]+/g, " ");
}

function parseAmzDateEpochSecs(amzDate: string): number | null {
  const m = /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/.exec(amzDate);
  if (!m) return null;
  const iso = `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}Z`;
  const ms = Date.parse(iso);
  return Number.isFinite(ms) ? Math.floor(ms / 1000) : null;
}

export interface SigV4VerifyResult {
  ok: boolean;
  error?: string;
}

/**
 * Verify an incoming HTTP request's AWS SigV4 Authorization header.
 * Returns `{ ok: true }` only if accessKey, clock skew, payload hash (if signed),
 * and constant-time HMAC-SHA256 signature all match.
 */
export async function verifySigV4Request(
  request: Request,
  bodyBytes: Uint8Array,
  expectedAccessKey: string,
  expectedSecretKey: string,
): Promise<SigV4VerifyResult> {
  const auth = request.headers.get("authorization");
  if (!auth || !auth.startsWith(`${SIGV4_ALGORITHM} `)) {
    return { ok: false, error: "missing or invalid AWS4-HMAC-SHA256 Authorization header" };
  }

  const params = auth.slice(SIGV4_ALGORITHM.length + 1);
  let credential = "";
  let signedHeadersRaw = "";
  let signature = "";
  for (const part of params.split(",")) {
    const trimmed = part.trim();
    const eq = trimmed.indexOf("=");
    if (eq <= 0) continue;
    const k = trimmed.slice(0, eq).trim();
    const v = trimmed.slice(eq + 1).trim();
    if (k === "Credential") credential = v;
    else if (k === "SignedHeaders") signedHeadersRaw = v;
    else if (k === "Signature") signature = v;
  }

  if (!credential || !signedHeadersRaw || !signature) {
    return { ok: false, error: "incomplete SigV4 Authorization fields" };
  }

  const credParts = credential.split("/");
  if (credParts.length !== 5 || credParts[3] !== S3_SERVICE || credParts[4] !== "aws4_request") {
    return { ok: false, error: "invalid SigV4 credential scope" };
  }
  const [accessKey, dateStamp, region] = credParts;
  if (!constantTimeEqualStrings(accessKey, expectedAccessKey)) {
    return { ok: false, error: "invalid S3 access key" };
  }

  const amzDate = request.headers.get("x-amz-date") ?? "";
  const reqEpoch = parseAmzDateEpochSecs(amzDate);
  if (reqEpoch === null || !amzDate.startsWith(dateStamp)) {
    return { ok: false, error: "missing or malformed x-amz-date" };
  }
  const nowSecs = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSecs - reqEpoch) > MAX_CLOCK_SKEW_SECS) {
    return { ok: false, error: "x-amz-date clock skew exceeds 15 minutes" };
  }

  const declaredHash = request.headers.get("x-amz-content-sha256") ?? "";
  let payloadHash = declaredHash;
  if (!declaredHash) {
    payloadHash = await sha256Hex(bodyBytes);
  } else if (declaredHash !== "UNSIGNED-PAYLOAD" && declaredHash !== "STREAMING-AWS4-HMAC-SHA256-PAYLOAD") {
    const actualHash = await sha256Hex(bodyBytes);
    if (!constantTimeEqualStrings(actualHash, declaredHash.toLowerCase())) {
      return { ok: false, error: "x-amz-content-sha256 body hash mismatch" };
    }
  }

  const url = new URL(request.url);
  const signedNames = signedHeadersRaw
    .split(";")
    .map((h) => h.trim().toLowerCase())
    .filter(Boolean);

  let canonicalHeaders = "";
  for (const name of signedNames) {
    let val = request.headers.get(name);
    if (val === null && name === "host") {
      val = url.host;
    }
    canonicalHeaders += `${name}:${normalizeHeaderValue(val ?? "")}\n`;
  }

  const rawQuery = url.search.startsWith("?") ? url.search.slice(1) : "";
  const canonicalReq = [
    request.method.toUpperCase(),
    canonicalUri(url.pathname),
    canonicalQueryString(rawQuery),
    canonicalHeaders,
    signedNames.join(";"),
    payloadHash,
  ].join("\n");

  const scope = `${dateStamp}/${region}/${S3_SERVICE}/aws4_request`;
  const stringToSign = [
    SIGV4_ALGORITHM,
    amzDate,
    scope,
    await sha256Hex(ENC.encode(canonicalReq)),
  ].join("\n");

  const kDate = await hmacSha256(ENC.encode(`AWS4${expectedSecretKey}`), ENC.encode(dateStamp));
  const kRegion = await hmacSha256(kDate, ENC.encode(region));
  const kService = await hmacSha256(kRegion, ENC.encode(S3_SERVICE));
  const kSigning = await hmacSha256(kService, ENC.encode("aws4_request"));
  const expectedSig = toHex(await hmacSha256(kSigning, ENC.encode(stringToSign)));

  if (!constantTimeEqualStrings(expectedSig, signature.toLowerCase())) {
    return { ok: false, error: "SigV4 signature mismatch" };
  }
  return { ok: true };
}
