/**
 * Unified outbound TCP dialer over `cloudflare:sockets` (`connect()`).
 *
 * Enforces host allow/deny policies, port 25 SMTP blocking, optional private-IP SSRF guard,
 * and automatic `FALLBACK_PROXY_IP` retry when `connect()` hits Cloudflare-owned CDN IP blocks.
 */

import { connect } from "cloudflare:sockets";
import { STATUS_CONN_REFUSED, STATUS_HOST_UNREACHABLE, STATUS_NOT_ALLOWED } from "./shardveil";

export interface OutboundPolicy {
  blockPrivate: boolean;
  allowHosts: string[];
  denyHosts: string[];
  fallbackProxyIp?: string;
}

export interface EnvPolicyVars {
  BLOCK_PRIVATE?: string;
  ALLOW_HOSTS?: string;
  DENY_HOSTS?: string;
  FALLBACK_PROXY_IP?: string;
}

export function parseOutboundPolicy(env: EnvPolicyVars): OutboundPolicy {
  const splitList = (raw?: string): string[] =>
    (raw ?? "")
      .split(",")
      .map((s) => s.trim().toLowerCase().replace(/\.+$/, ""))
      .filter(Boolean);

  return {
    blockPrivate: (env.BLOCK_PRIVATE ?? "true").trim().toLowerCase() !== "false",
    allowHosts: splitList(env.ALLOW_HOSTS),
    denyHosts: splitList(env.DENY_HOSTS),
    fallbackProxyIp: env.FALLBACK_PROXY_IP?.trim() || undefined,
  };
}

function hostMatches(hostLower: string, pattern: string): boolean {
  if (!pattern) return false;
  if (pattern.startsWith("*.")) {
    const suffix = pattern.slice(2);
    return hostLower === suffix || hostLower.endsWith(`.${suffix}`);
  }
  return hostLower === pattern;
}

function isNonPublicIPv4(ip: string): boolean {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (!m) return false;
  const [a, b, c, d] = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
  if (a > 255 || b > 255 || c > 255 || d > 255) return true;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  if (a === 198 && (b === 18 || b === 19)) return true; // Benchmark
  if (a >= 224) return true; // Multicast / reserved
  return false;
}

function isNonPublicHostLiteral(hostLower: string): boolean {
  const clean = hostLower.replace(/^\[|\]$/g, "");
  if (clean === "localhost" || clean.endsWith(".localhost") || clean === "::1" || clean === "::") {
    return true;
  }
  if (clean.startsWith("fe80:") || clean.startsWith("fc") || clean.startsWith("fd")) {
    return true;
  }
  if (clean.startsWith("::ffff:")) {
    return isNonPublicIPv4(clean.slice(7));
  }
  return isNonPublicIPv4(clean);
}

export function validateDestination(
  host: string,
  port: number,
  policy: OutboundPolicy,
): { ok: true } | { ok: false; status: number; reason: string } {
  const normalized = host.trim().replace(/\.+$/, "").toLowerCase();
  if (!normalized || port <= 0 || port > 65535) {
    return { ok: false, status: STATUS_NOT_ALLOWED, reason: "invalid destination host or port" };
  }
  if (port === 25) {
    return {
      ok: false,
      status: STATUS_NOT_ALLOWED,
      reason: "port 25 (SMTP) is prohibited on Cloudflare Workers",
    };
  }
  if (policy.denyHosts.some((p) => hostMatches(normalized, p))) {
    return {
      ok: false,
      status: STATUS_NOT_ALLOWED,
      reason: `destination '${host}' blocked by DENY_HOSTS policy`,
    };
  }
  if (policy.allowHosts.length > 0 && !policy.allowHosts.some((p) => hostMatches(normalized, p))) {
    return {
      ok: false,
      status: STATUS_NOT_ALLOWED,
      reason: `destination '${host}' not permitted by ALLOW_HOSTS policy`,
    };
  }
  if (policy.blockPrivate && isNonPublicHostLiteral(normalized)) {
    return {
      ok: false,
      status: STATUS_NOT_ALLOWED,
      reason: `destination '${host}' blocked by BLOCK_PRIVATE policy`,
    };
  }
  return { ok: true };
}

function parseFallbackHostPort(spec: string, defaultPort: number): { hostname: string; port: number } {
  const trimmed = spec.trim();
  const lastColon = trimmed.lastIndexOf(":");
  if (lastColon > 0 && !trimmed.endsWith("]")) {
    const maybePort = Number(trimmed.slice(lastColon + 1));
    if (Number.isInteger(maybePort) && maybePort > 0 && maybePort <= 65535) {
      return { hostname: trimmed.slice(0, lastColon), port: maybePort };
    }
  }
  return { hostname: trimmed, port: defaultPort };
}

export type DialResult =
  | { ok: true; socket: Socket; usedFallback: boolean }
  | { ok: false; status: number; reason: string };

/**
 * Dial an outbound TCP destination via `cloudflare:sockets`.
 * If Cloudflare blocks connecting to a Cloudflare-proxied CDN IP and `FALLBACK_PROXY_IP` is set,
 * retries automatically against the configured fallback IP/relay.
 */
export async function dialOutboundTcp(
  host: string,
  port: number,
  policy: OutboundPolicy,
): Promise<DialResult> {
  const check = validateDestination(host, port, policy);
  if (!check.ok) return check;

  const tryOpen = async (hostname: string, targetPort: number): Promise<Socket> => {
    const sock = connect({ hostname, port: targetPort });
    await sock.opened;
    return sock;
  };

  try {
    const sock = await tryOpen(host, port);
    return { ok: true, socket: sock, usedFallback: false };
  } catch (primaryErr) {
    const msg = primaryErr instanceof Error ? primaryErr.message : String(primaryErr);

    // Retry via user-provided FALLBACK_PROXY_IP when targeting Cloudflare-owned CDN IPs
    if (policy.fallbackProxyIp) {
      try {
        const fb = parseFallbackHostPort(policy.fallbackProxyIp, port);
        const sock = await tryOpen(fb.hostname, fb.port);
        return { ok: true, socket: sock, usedFallback: true };
      } catch (fbErr) {
        const fbMsg = fbErr instanceof Error ? fbErr.message : String(fbErr);
        return {
          ok: false,
          status: STATUS_HOST_UNREACHABLE,
          reason: `primary dial failed (${msg}); fallback '${policy.fallbackProxyIp}' failed (${fbMsg})`,
        };
      }
    }

    const lowered = msg.toLowerCase();
    const status = lowered.includes("refused") ? STATUS_CONN_REFUSED : STATUS_HOST_UNREACHABLE;
    return { ok: false, status, reason: msg };
  }
}
