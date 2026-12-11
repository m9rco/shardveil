#!/usr/bin/env node
/**
 * Full Local Dual-Entry End-to-End Integration Test for ShardVeil Cloudflare Workers + R2 Exit.
 *
 * Tests BOTH Entry 1A (Unmodified Rust `shardveil proxy-client` -> SigV4 R2 S3 -> ProxyExitDO)
 * AND Entry 1B (Rust `shardveil proxy-client --cf-worker` -> Stateless WebSocket -> TCP)
 * live against `wrangler dev` + a local HTTP origin server!
 */

import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WORKER_DIR = path.resolve(__dirname, "..");
const REPO_ROOT = path.resolve(WORKER_DIR, "../..");

function log(msg) {
  console.log(`\x1b[36m[cf-exit-e2e]\x1b[0m ${msg}`);
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function waitForPort(port, timeoutMs = 15_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      await new Promise((resolve, reject) => {
        const sock = net.connect(port, "127.0.0.1");
        sock.once("connect", () => {
          sock.destroy();
          resolve();
        });
        sock.once("error", reject);
      });
      return;
    } catch {
      await sleep(100);
    }
  }
  throw new Error(`Timed out waiting for TCP port 127.0.0.1:${port}`);
}

async function waitForHttpHealth(url, timeoutMs = 30_000) {
  const deadline = Date.now() + timeoutMs;
  let lastErr = "";
  while (Date.now() < deadline) {
    try {
      const res = await fetch(url);
      if (res.ok) return await res.json();
      lastErr = `HTTP ${res.status}`;
    } catch (e) {
      lastErr = String(e);
    }
    await sleep(250);
  }
  throw new Error(`Timed out waiting for ${url} (${lastErr})`);
}

function runSyncOrThrow(cmd, args, opts = {}) {
  const res = spawnSync(cmd, args, {
    encoding: "utf8",
    ...opts,
  });
  if (res.status !== 0) {
    throw new Error(
      `Command failed (${res.status}): ${cmd} ${args.join(" ")}\nSTDOUT:\n${res.stdout}\nSTDERR:\n${res.stderr}`,
    );
  }
  return res;
}

function findOrBuildShardveilBin() {
  const debugBin = path.join(REPO_ROOT, "target", "debug", "shardveil");
  const releaseBin = path.join(REPO_ROOT, "target", "release", "shardveil");
  if (fs.existsSync(debugBin)) return debugBin;
  if (fs.existsSync(releaseBin)) return releaseBin;
  log("Building Rust shardveil binary (`cargo build --bin shardveil`)...");
  runSyncOrThrow("cargo", ["build", "--bin", "shardveil"], {
    cwd: REPO_ROOT,
    stdio: "inherit",
  });
  return debugBin;
}

function startOriginServer() {
  const largePayload = Buffer.alloc(65536);
  for (let i = 0; i < largePayload.length; i++) {
    largePayload[i] = (i * 31 + 17) & 0xff;
  }
  const largeSha256 = crypto.createHash("sha256").update(largePayload).digest("hex");

  const server = http.createServer((req, res) => {
    const u = new URL(req.url || "/", "http://127.0.0.1");
    if (u.pathname === "/echo") {
      const body = JSON.stringify({
        ok: true,
        entry: u.searchParams.get("entry") || "",
        method: req.method,
        path: u.pathname,
      });
      res.writeHead(200, {
        "content-type": "application/json",
        "content-length": Buffer.byteLength(body),
      });
      res.end(body);
      return;
    }
    if (u.pathname === "/large") {
      res.writeHead(200, {
        "content-type": "application/octet-stream",
        "content-length": largePayload.length,
        "x-expected-sha256": largeSha256,
      });
      res.end(largePayload);
      return;
    }
    res.writeHead(404);
    res.end("not found");
  });

  return new Promise((resolve, reject) => {
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      resolve({ server, port, largeSha256, largeLen: largePayload.length });
    });
  });
}

function cleanEnv(extra = {}) {
  const env = { ...process.env, ...extra };
  for (const k of [
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
  ]) {
    delete env[k];
  }
  return env;
}

function curlRequest(args) {
  return new Promise((resolve, reject) => {
    const proc = spawn("curl", ["-sS", "--noproxy", "", "--max-time", "20", ...args], {
      env: cleanEnv(),
    });
    const chunks = [];
    const errChunks = [];
    proc.stdout.on("data", (d) => chunks.push(d));
    proc.stderr.on("data", (d) => errChunks.push(d));
    proc.on("error", reject);
    proc.on("close", (code) => {
      resolve({
        code,
        stdout: Buffer.concat(chunks),
        stderr: Buffer.concat(errChunks).toString("utf8"),
      });
    });
  });
}

async function main() {
  const shardveilBin = findOrBuildShardveilBin();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "shardveil-cf-e2e-"));
  const svHome = path.join(tmpDir, "sv-home");
  const persistDir = path.join(tmpDir, "wrangler-state");
  fs.mkdirSync(svHome, { recursive: true });

  const devVarsPath = path.join(WORKER_DIR, ".dev.vars");
  const hadDevVars = fs.existsSync(devVarsPath);
  const backupDevVars = hadDevVars ? fs.readFileSync(devVarsPath, "utf8") : null;

  const procs = [];
  const spawnTracked = (cmd, args, opts = {}) => {
    const child = spawn(cmd, args, {
      stdio: ["ignore", "pipe", "pipe"],
      detached: process.platform !== "win32",
      ...opts,
    });
    const logs = [];
    const pushLog = (prefix, chunk) => {
      const text = chunk.toString("utf8");
      logs.push(`${prefix}${text}`);
      if (process.env.DEBUG_E2E === "1") {
        process.stderr.write(`[${prefix}] ${text}`);
      }
    };
    child.stdout.on("data", (d) => pushLog("out:", d));
    child.stderr.on("data", (d) => pushLog("err:", d));
    procs.push(child);
    return { child, getLogs: () => logs.join("") };
  };

  let origin = null;

  try {
    // 1. Start local HTTP origin server
    origin = await startOriginServer();
    log(`Local HTTP test origin listening on 127.0.0.1:${origin.port}`);

    // 2. Initialize temporary Rust shardveil client identity
    const initEnv = cleanEnv({ SHARDVEIL_HOME: svHome });
    const initRes = runSyncOrThrow(shardveilBin, ["init"], { env: initEnv });
    const pubMatch = /Public Line\s*:\s*(shardveil-v1\s+\S+)/.exec(initRes.stdout);
    assert.ok(pubMatch, `Failed to parse Public Line from shardveil init:\n${initRes.stdout}`);
    const clientPublicLine = pubMatch[1].trim();
    log(`Initialized client identity: ${clientPublicLine.slice(0, 32)}...`);

    // 3. Write temporary .dev.vars for local wrangler dev
    const s3AccessKey = "SVE2E" + crypto.randomBytes(8).toString("hex").toUpperCase();
    const s3SecretKey = crypto.randomBytes(20).toString("hex");
    const workerToken = crypto.randomBytes(20).toString("hex");
    const ssPassword = crypto.randomBytes(16).toString("hex");
    const workerSeedB64 = crypto.randomBytes(32).toString("base64");

    fs.writeFileSync(
      devVarsPath,
      [
        `S3_ACCESS_KEY=${s3AccessKey}`,
        `S3_SECRET_KEY=${s3SecretKey}`,
        `WORKER_TOKEN=${workerToken}`,
        `SS_PASSWORD=${ssPassword}`,
        `WORKER_MASTER_SEED_B64=${workerSeedB64}`,
        `CLIENT_PEER_IDENTITY=${clientPublicLine}`,
        "",
      ].join("\n"),
      { mode: 0o600 },
    );

    // 4. Launch `wrangler dev` locally
    const workerPort = await getFreePort();
    const inspectorPort = await getFreePort();
    const wranglerBin = path.join(
      WORKER_DIR,
      "node_modules",
      ".bin",
      process.platform === "win32" ? "wrangler.cmd" : "wrangler",
    );
    log(`Starting local wrangler dev on 127.0.0.1:${workerPort}...`);
    const wrangler = spawnTracked(
      wranglerBin,
      [
        "dev",
        "--port",
        String(workerPort),
        "--ip",
        "127.0.0.1",
        "--inspector-port",
        String(inspectorPort),
        "--persist-to",
        persistDir,
        "--var",
        "BLOCK_PRIVATE:false",
        "--var",
        "LONG_POLL_MS:4000",
        "--show-interactive-dev-session=false",
      ],
      { cwd: WORKER_DIR, env: cleanEnv() },
    );

    const workerBase = `http://127.0.0.1:${workerPort}`;
    const health = await waitForHttpHealth(`${workerBase}/_shardveil/healthz`, 35_000);
    assert.equal(health.ok, true, "healthz should report ok: true");
    log(`Worker ready: ${JSON.stringify(health.entries)}`);

    // 5. Verify camouflage homepage & auth guards
    const homeRes = await fetch(`${workerBase}/`);
    assert.equal(homeRes.status, 200);
    const homeHtml = await homeRes.text();
    assert.match(homeHtml, /Edge Telemetry Storage/);

    const unauthId = await fetch(`${workerBase}/_shardveil/identity`);
    assert.equal(unauthId.status, 403, "unauthenticated /_shardveil/identity must be 403");

    const unauthS3 = await fetch(`${workerBase}/shardveil-r2/proxy-s2c/.idex`);
    assert.equal(unauthS3.status, 403, "unauthenticated S3 GET must be 403");

    const idRes = await fetch(`${workerBase}/_shardveil/identity`, {
      headers: { Authorization: `Bearer ${workerToken}` },
    });
    assert.equal(idRes.status, 200);
    const workerMeta = await idRes.json();
    assert.match(workerMeta.public_line, /^shardveil-v1 /);
    log(`Fetched Worker identity: ${workerMeta.fingerprint}`);

    // =========================================================================
    // TEST SUITE 1: Entry 1B — Direct Stateless WebSocket Exit (`/ws`)
    // =========================================================================
    const port1b = await getFreePort();
    log(`Starting Entry 1B proxy-client on 127.0.0.1:${port1b}...`);
    const proxy1b = spawnTracked(
      shardveilBin,
      [
        "proxy-client",
        "--cf-worker",
        `ws://127.0.0.1:${workerPort}/ws`,
        "--worker-token",
        workerToken,
        "--auth",
        "sv1b:pass1b",
        "--listen",
        `127.0.0.1:${port1b}`,
      ],
      { env: initEnv },
    );
    await waitForPort(port1b);

    const t1bStart = Date.now();
    const r1bSocks = await curlRequest([
      "--socks5-hostname",
      `sv1b:pass1b@127.0.0.1:${port1b}`,
      `http://127.0.0.1:${origin.port}/echo?entry=1b-socks5`,
    ]);
    assert.equal(r1bSocks.code, 0, `1B SOCKS5 failed: ${r1bSocks.stderr}\n${proxy1b.getLogs()}`);
    assert.equal(JSON.parse(r1bSocks.stdout.toString()).entry, "1b-socks5");
    const rtt1bMs = Date.now() - t1bStart;
    log(`  [PASS] 1B SOCKS5h (${rtt1bMs} ms)`);

    const r1bConnect = await curlRequest([
      "-p",
      "-x",
      `http://sv1b:pass1b@127.0.0.1:${port1b}`,
      `http://127.0.0.1:${origin.port}/echo?entry=1b-connect`,
    ]);
    assert.equal(r1bConnect.code, 0, `1B HTTP CONNECT failed: ${r1bConnect.stderr}`);
    assert.equal(JSON.parse(r1bConnect.stdout.toString()).entry, "1b-connect");
    log("  [PASS] 1B HTTP CONNECT");

    const r1bPlain = await curlRequest([
      "-x",
      `http://sv1b:pass1b@127.0.0.1:${port1b}`,
      `http://127.0.0.1:${origin.port}/echo?entry=1b-plain`,
    ]);
    assert.equal(r1bPlain.code, 0, `1B Plain HTTP failed: ${r1bPlain.stderr}`);
    assert.equal(JSON.parse(r1bPlain.stdout.toString()).entry, "1b-plain");
    log("  [PASS] 1B Plain HTTP Proxy");

    const r1bLarge = await curlRequest([
      "--socks5-hostname",
      `sv1b:pass1b@127.0.0.1:${port1b}`,
      `http://127.0.0.1:${origin.port}/large`,
    ]);
    assert.equal(r1bLarge.code, 0, `1B 64KiB transfer failed: ${r1bLarge.stderr}`);
    assert.equal(r1bLarge.stdout.length, origin.largeLen);
    assert.equal(
      crypto.createHash("sha256").update(r1bLarge.stdout).digest("hex"),
      origin.largeSha256,
    );
    log("  [PASS] 1B 64 KiB streaming integrity (SHA-256 verified)");

    const r1bBadAuth = await curlRequest([
      "-o",
      "/dev/null",
      "-w",
      "%{http_code}",
      "-x",
      `http://sv1b:WRONG@127.0.0.1:${port1b}`,
      `http://127.0.0.1:${origin.port}/echo`,
    ]);
    assert.equal(r1bBadAuth.stdout.toString().trim(), "407", "Bad proxy auth must return 407");
    log("  [PASS] 1B Local proxy auth guard (407)");

    // Verify wrong Worker Bearer token is rejected
    const port1bBad = await getFreePort();
    spawnTracked(
      shardveilBin,
      [
        "proxy-client",
        "--cf-worker",
        `ws://127.0.0.1:${workerPort}/ws`,
        "--worker-token",
        "invalid-token-should-403",
        "--listen",
        `127.0.0.1:${port1bBad}`,
      ],
      { env: initEnv },
    );
    await waitForPort(port1bBad);
    const r1bBadTok = await curlRequest([
      "--socks5-hostname",
      `127.0.0.1:${port1bBad}`,
      `http://127.0.0.1:${origin.port}/echo`,
    ]);
    assert.notEqual(r1bBadTok.code, 0, "Wrong Worker Bearer token must be rejected");
    log("  [PASS] 1B Worker Bearer token guard (403)");

    // =========================================================================
    // TEST SUITE 2: Entry 1A — Unmodified R2 S3 + Long-Poll (`ProxyExitDO`)
    // =========================================================================
    log("Configuring unmodified Entry 1A channel (`--mode direct --no-encrypt`)...");
    runSyncOrThrow(
      shardveilBin,
      [
        "channel",
        "add",
        "cf-exit",
        "--provider",
        "custom",
        "--endpoint",
        workerBase,
        "--bucket",
        "shardveil-r2",
        "--region",
        "auto",
        "--access-key",
        s3AccessKey,
        "--secret-key",
        s3SecretKey,
        "--peer",
        workerMeta.public_line,
        "--mode",
        "direct",
        "--no-encrypt",
      ],
      { env: initEnv },
    );

    const port1a = await getFreePort();
    log(`Starting unmodified Entry 1A proxy-client on 127.0.0.1:${port1a}...`);
    const proxy1a = spawnTracked(
      shardveilBin,
      ["proxy-client", "cf-exit", "--listen", `127.0.0.1:${port1a}`],
      { env: initEnv },
    );
    await waitForPort(port1a);
    // Let initial `inspect_idex()` settle cleanly
    await sleep(300);

    const t1aStart = Date.now();
    const r1aSocks = await curlRequest([
      "--socks5-hostname",
      `127.0.0.1:${port1a}`,
      `http://127.0.0.1:${origin.port}/echo?entry=1a-socks5`,
    ]);
    assert.equal(
      r1aSocks.code,
      0,
      `1A SOCKS5 failed: ${r1aSocks.stderr}\nProxy1A:\n${proxy1a.getLogs()}\nWrangler:\n${wrangler.getLogs()}`,
    );
    assert.equal(JSON.parse(r1aSocks.stdout.toString()).entry, "1a-socks5");
    const rtt1aFirstMs = Date.now() - t1aStart;
    log(`  [PASS] 1A SOCKS5h first request (${rtt1aFirstMs} ms)`);

    // Second request uses hot Long-Poll connection!
    const t1aHot = Date.now();
    const r1aConnect = await curlRequest([
      "-p",
      "-x",
      `http://127.0.0.1:${port1a}`,
      `http://127.0.0.1:${origin.port}/echo?entry=1a-connect`,
    ]);
    assert.equal(
      r1aConnect.code,
      0,
      `1A HTTP CONNECT failed: ${r1aConnect.stderr}\nWrangler:\n${wrangler.getLogs()}`,
    );
    assert.equal(JSON.parse(r1aConnect.stdout.toString()).entry, "1a-connect");
    const rtt1aHotMs = Date.now() - t1aHot;
    log(`  [PASS] 1A HTTP CONNECT hot Long-Poll (${rtt1aHotMs} ms)`);

    const r1aPlain = await curlRequest([
      "-x",
      `http://127.0.0.1:${port1a}`,
      `http://127.0.0.1:${origin.port}/echo?entry=1a-plain`,
    ]);
    assert.equal(r1aPlain.code, 0, `1A Plain HTTP failed: ${r1aPlain.stderr}`);
    assert.equal(JSON.parse(r1aPlain.stdout.toString()).entry, "1a-plain");
    log("  [PASS] 1A Plain HTTP Proxy");

    const r1aLarge = await curlRequest([
      "--socks5-hostname",
      `127.0.0.1:${port1a}`,
      `http://127.0.0.1:${origin.port}/large`,
    ]);
    assert.equal(
      r1aLarge.code,
      0,
      `1A 64KiB deflate-raw transfer failed: ${r1aLarge.stderr}\nWrangler:\n${wrangler.getLogs()}`,
    );
    assert.equal(r1aLarge.stdout.length, origin.largeLen);
    assert.equal(
      crypto.createHash("sha256").update(r1aLarge.stdout).digest("hex"),
      origin.largeSha256,
    );
    log("  [PASS] 1A 64 KiB deflate-raw + R2 S3 streaming integrity (SHA-256 verified)");

    // =========================================================================
    // TEST SUITE 3: Entry 1C — Standard Shadowsocks AEAD over WebSocket (`/ss`)
    // =========================================================================
    const unauthSsCfg = await fetch(`${workerBase}/_shardveil/ss-config`);
    assert.equal(unauthSsCfg.status, 403, "unauthenticated /_shardveil/ss-config must be 403");
    const ssCfgRes = await fetch(`${workerBase}/_shardveil/ss-config`, {
      headers: { Authorization: `Bearer ${workerToken}` },
    });
    assert.equal(ssCfgRes.status, 200);
    const ssCfg = await ssCfgRes.json();
    assert.equal(ssCfg.cipher, "aes-256-gcm");
    assert.match(ssCfg.ss_uri, /^ss:\/\//);
    assert.match(ssCfg.clash_yaml, /plugin: v2ray-plugin/);

    const port1c = await getFreePort();
    log(`Starting Entry 1C SS-over-WS proxy-client on 127.0.0.1:${port1c}...`);
    const proxy1c = spawnTracked(
      shardveilBin,
      [
        "proxy-client",
        "--ss-ws",
        `ws://127.0.0.1:${workerPort}/ss`,
        "--ss-password",
        ssPassword,
        "--listen",
        `127.0.0.1:${port1c}`,
      ],
      { env: initEnv },
    );
    await waitForPort(port1c);

    const t1cStart = Date.now();
    const r1cSocks = await curlRequest([
      "--socks5-hostname",
      `127.0.0.1:${port1c}`,
      `http://127.0.0.1:${origin.port}/echo?entry=1c-ss-socks5`,
    ]);
    assert.equal(
      r1cSocks.code,
      0,
      `1C SS-WS SOCKS5 failed: ${r1cSocks.stderr}\nProxy1C:\n${proxy1c.getLogs()}\nWrangler:\n${wrangler.getLogs()}`,
    );
    assert.equal(JSON.parse(r1cSocks.stdout.toString()).entry, "1c-ss-socks5");
    const rtt1cMs = Date.now() - t1cStart;
    log(`  [PASS] 1C SS-over-WS SOCKS5h (${rtt1cMs} ms)`);

    const r1cConnect = await curlRequest([
      "-p",
      "-x",
      `http://127.0.0.1:${port1c}`,
      `http://127.0.0.1:${origin.port}/echo?entry=1c-ss-connect`,
    ]);
    assert.equal(r1cConnect.code, 0, `1C SS-WS HTTP CONNECT failed: ${r1cConnect.stderr}`);
    assert.equal(JSON.parse(r1cConnect.stdout.toString()).entry, "1c-ss-connect");
    log("  [PASS] 1C SS-over-WS HTTP CONNECT");

    const r1cLarge = await curlRequest([
      "--socks5-hostname",
      `127.0.0.1:${port1c}`,
      `http://127.0.0.1:${origin.port}/large`,
    ]);
    assert.equal(r1cLarge.code, 0, `1C SS-WS 64KiB transfer failed: ${r1cLarge.stderr}`);
    assert.equal(r1cLarge.stdout.length, origin.largeLen);
    assert.equal(
      crypto.createHash("sha256").update(r1cLarge.stdout).digest("hex"),
      origin.largeSha256,
    );
    log("  [PASS] 1C SS-over-WS 64 KiB multi-chunk AEAD integrity (SHA-256 verified)");

    // Wrong SS password must fail cleanly
    const port1cBad = await getFreePort();
    spawnTracked(
      shardveilBin,
      [
        "proxy-client",
        "--ss-ws",
        `ws://127.0.0.1:${workerPort}/ss`,
        "--ss-password",
        "wrong-ss-password",
        "--listen",
        `127.0.0.1:${port1cBad}`,
      ],
      { env: initEnv },
    );
    await waitForPort(port1cBad);
    const r1cBad = await curlRequest([
      "--socks5-hostname",
      `127.0.0.1:${port1cBad}`,
      `http://127.0.0.1:${origin.port}/echo`,
    ]);
    assert.notEqual(r1cBad.code, 0, "Wrong SS password must be rejected");
    log("  [PASS] 1C SS-over-WS wrong password silent drop");

    log("================================================================");
    log(
      `ALL TRIPLE-ENTRY E2E CHECKS PASSED! (1B=${rtt1bMs}ms | 1C-SS=${rtt1cMs}ms | 1A=${rtt1aHotMs}ms)`,
    );
    log("================================================================");
  } finally {
    for (const p of procs) {
      if (!p.pid) continue;
      try {
        if (process.platform !== "win32") {
          process.kill(-p.pid, "SIGTERM");
        } else {
          p.kill("SIGTERM");
        }
      } catch {
        // ignore
      }
    }
    await sleep(200);
    for (const p of procs) {
      if (!p.pid) continue;
      try {
        if (process.platform !== "win32") {
          process.kill(-p.pid, "SIGKILL");
        } else {
          p.kill("SIGKILL");
        }
      } catch {
        // ignore
      }
    }
    if (origin?.server) {
      origin.server.closeAllConnections?.();
      origin.server.close();
    }
    if (hadDevVars && backupDevVars !== null) {
      fs.writeFileSync(devVarsPath, backupDevVars, { mode: 0o600 });
    } else if (fs.existsSync(devVarsPath)) {
      fs.unlinkSync(devVarsPath);
    }
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

main()
  .then(() => process.exit(0))
  .catch((err) => {
    console.error("\x1b[31m[cf-exit-e2e FAILED]\x1b[0m", err);
    process.exit(1);
  });
