/**
 * Entry 1B: Stateless Direct WebSocket <-> Outbound TCP (`cloudflare:sockets`) Serverless Exit.
 *
 * - Zero Durable Object required (1 TCP connection = 1 Worker invocation, 100k free streams/day!).
 * - Supports 0-RTT early data on the binary Open Frame for 30-80ms edge latency.
 * - Authenticated via constant-time Bearer token (`Authorization: Bearer <token>` or `X-ShardVeil-Token`).
 *
 * Binary Open Frame (Client -> Worker, first WebSocket binary message):
 *   [0]        version = 0x01
 *   [1..3]     host_len (u16 BE)
 *   [3..3+N]   host (UTF-8 domain or IP literal)
 *   [3+N..5+N] port (u16 BE)
 *   [5+N..]    optional 0-RTT early payload bytes (piped immediately after TCP connect!)
 *
 * Binary Ack Frame (Worker -> Client, first WebSocket binary message):
 *   [0]        status (0x00 = OK, 0x01 = general error, 0x02 = policy blocked, 0x03 = unreachable, 0x04 = refused)
 *   [1..]      optional UTF-8 error message
 *
 * Subsequent binary frames in both directions carry raw TCP stream bytes.
 */

import { dialOutboundTcp, parseOutboundPolicy } from "./outbound";
import { CfExitEnv } from "./r2_exit_do";
import {
  encodeOpenAck,
  readU16BE,
  STATUS_GENERAL_FAILURE,
  STATUS_OK,
} from "./shardveil";
import { constantTimeEqualStrings } from "./sigv4";

const WS_OPEN_VERSION = 0x01;
const DEC = new TextDecoder();

function extractBearerToken(request: Request): string {
  const auth = request.headers.get("authorization") ?? "";
  if (auth.toLowerCase().startsWith("bearer ")) {
    return auth.slice(7).trim();
  }
  const alt = request.headers.get("x-shardveil-token") ?? "";
  return alt.trim();
}

export async function handleWsExit(request: Request, env: CfExitEnv): Promise<Response> {
  const expectedToken = (env.WORKER_TOKEN || env.S3_SECRET_KEY || "").trim();
  if (!expectedToken) {
    return new Response("Worker token not configured", { status: 503 });
  }

  const provided = extractBearerToken(request);
  if (!provided || !constantTimeEqualStrings(provided, expectedToken)) {
    return new Response("Forbidden", { status: 403 });
  }

  if ((request.headers.get("upgrade") ?? "").toLowerCase() !== "websocket") {
    return new Response("Expected WebSocket upgrade", { status: 426 });
  }

  const pair = new WebSocketPair();
  const [clientWs, serverWs] = Object.values(pair);
  serverWs.accept();

  const policy = parseOutboundPolicy(env);

  let opened = false;
  let closing = false;
  let tcpSocket: Socket | null = null;
  let tcpWriter: WritableStreamDefaultWriter<Uint8Array> | null = null;
  // Buffer messages arriving while TCP connect is in flight
  let earlyQueue: Uint8Array[] = [];

  const cleanup = (wsCode = 1000, wsReason = "closed") => {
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
      serverWs.close(wsCode, wsReason);
    } catch {
      // ignore
    }
  };

  const handleOpenFrame = async (bytes: Uint8Array) => {
    if (bytes.length < 5 || bytes[0] !== WS_OPEN_VERSION) {
      serverWs.send(encodeOpenAck(STATUS_GENERAL_FAILURE, "malformed WS open frame"));
      cleanup(1002, "protocol error");
      return;
    }
    const hostLen = readU16BE(bytes, 1);
    if (bytes.length < 5 + hostLen) {
      serverWs.send(encodeOpenAck(STATUS_GENERAL_FAILURE, "truncated WS open frame"));
      cleanup(1002, "protocol error");
      return;
    }
    const host = DEC.decode(bytes.subarray(3, 3 + hostLen));
    const port = readU16BE(bytes, 3 + hostLen);
    const earlyData = bytes.subarray(5 + hostLen);

    const dial = await dialOutboundTcp(host, port, policy);
    if (!dial.ok) {
      serverWs.send(encodeOpenAck(dial.status, dial.reason));
      cleanup(1000, "dial failed");
      return;
    }

    if (closing) {
      try {
        await dial.socket.close();
      } catch {
        // ignore
      }
      return;
    }

    tcpSocket = dial.socket;
    tcpWriter = dial.socket.writable.getWriter();

    // Send OK ACK first
    serverWs.send(encodeOpenAck(STATUS_OK, ""));

    // Write any 0-RTT early payload + buffered frames
    try {
      if (earlyData.length > 0) {
        await tcpWriter.write(earlyData);
      }
      for (const chunk of earlyQueue) {
        await tcpWriter.write(chunk);
      }
      earlyQueue = [];
    } catch {
      cleanup(1011, "tcp write error");
      return;
    }

    // Pump remote TCP -> WebSocket
    const reader = dial.socket.readable.getReader();
    try {
      while (!closing) {
        const { value, done } = await reader.read();
        if (done) break;
        if (value && value.length > 0) {
          serverWs.send(value);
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

  serverWs.addEventListener("message", (event) => {
    if (closing) return;
    let bytes: Uint8Array;
    if (event.data instanceof ArrayBuffer) {
      bytes = new Uint8Array(event.data);
    } else if (typeof event.data === "string") {
      bytes = new TextEncoder().encode(event.data);
    } else {
      return;
    }

    if (!opened) {
      opened = true;
      void handleOpenFrame(bytes);
      return;
    }

    if (tcpWriter) {
      tcpWriter.write(bytes).catch(() => cleanup(1011, "tcp write failed"));
    } else {
      earlyQueue.push(bytes);
    }
  });

  serverWs.addEventListener("close", () => cleanup(1000, "client closed"));
  serverWs.addEventListener("error", () => cleanup(1011, "ws error"));

  return new Response(null, { status: 101, webSocket: clientWs });
}
