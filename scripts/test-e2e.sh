#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

# Isolate local loopback E2E tests from any host proxy environment variables
unset HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY http_proxy https_proxy all_proxy no_proxy

echo "==> Building shardveil & shardveil-s3 binaries..."
cargo build --bins

S3_BIN="$ROOT_DIR/target/debug/shardveil-s3"
AGENT_BIN="$ROOT_DIR/target/debug/shardveil"
DESKTOP_BIN="$ROOT_DIR/target/debug/shardveil-desktop"

TMP_DIR="$(mktemp -d /tmp/shardveil-e2e.XXXXXX)"
PIDS=()
cleanup() {
  for pid in "${PIDS[@]:-}"; do
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  done
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

hash_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

wait_s3() {
  local url="$1"
  for _ in $(seq 1 40); do
    if curl -fsS "${url}/_shardveil/healthz" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.2
  done
  echo "ERROR: shardveil-s3 at ${url} did not become healthy" >&2
  return 1
}

echo "==> [1/9] Testing shell completion generation & default install.sh completion installation..."
PKG_DIR="$TMP_DIR/pkg"
mkdir -p "$PKG_DIR/completions"
cp "$AGENT_BIN" "$DESKTOP_BIN" "$S3_BIN" "$PKG_DIR/"
for bin in shardveil shardveil-s3; do
  "$PKG_DIR/$bin" completions bash --out "$PKG_DIR/completions/${bin}.bash"
  "$PKG_DIR/$bin" completions zsh --out "$PKG_DIR/completions/_${bin}"
  "$PKG_DIR/$bin" completions fish --out "$PKG_DIR/completions/${bin}.fish"
  "$PKG_DIR/$bin" completions powershell --out "$PKG_DIR/completions/_${bin}.ps1"
  test -s "$PKG_DIR/completions/${bin}.bash"
  test -s "$PKG_DIR/completions/_${bin}"
  test -s "$PKG_DIR/completions/${bin}.fish"
  test -s "$PKG_DIR/completions/_${bin}.ps1"
done
tar -czf "$TMP_DIR/local-bundle.tar.gz" -C "$PKG_DIR" .

INST_HOME="$TMP_DIR/inst-home"
INST_PREFIX="$TMP_DIR/inst-prefix"
mkdir -p "$INST_HOME"
# Default install (--role agent): installs shardveil + completions without self-hosted server
HOME="$INST_HOME" XDG_DATA_HOME="$INST_HOME/.local/share" XDG_CONFIG_HOME="$INST_HOME/.config" \
  ./install.sh --local-archive "$TMP_DIR/local-bundle.tar.gz" --prefix "$INST_PREFIX" >/dev/null
test -x "$INST_PREFIX/bin/shardveil"
test -x "$INST_PREFIX/bin/shardveil-desktop"
test ! -e "$INST_PREFIX/bin/shardveil-s3"
test -s "$INST_HOME/.local/share/bash-completion/completions/shardveil"
test -s "$INST_HOME/.zfunc/_shardveil"
test -s "$INST_HOME/.config/fish/completions/shardveil.fish"

# Optional --role both: installs both shardveil + self-hosted shardveil-s3 + all completions
HOME="$INST_HOME" XDG_DATA_HOME="$INST_HOME/.local/share" XDG_CONFIG_HOME="$INST_HOME/.config" \
  ./install.sh --role both --local-archive "$TMP_DIR/local-bundle.tar.gz" --prefix "$INST_PREFIX" >/dev/null
test -x "$INST_PREFIX/bin/shardveil-s3"
test -s "$INST_HOME/.local/share/bash-completion/completions/shardveil-s3"
test -s "$INST_HOME/.zfunc/_shardveil-s3"
test -s "$INST_HOME/.config/fish/completions/shardveil-s3.fish"
MODES_OUT="$("$INST_PREFIX/bin/shardveil" modes)"
echo "$MODES_OUT" | grep -q "direct (default)"
echo "$MODES_OUT" | grep -q "lite"
echo "$MODES_OUT" | grep -q "resilient"
echo "    [OK] Default agent install + optional --role both + bash/zsh/fish/powershell completions verified!"

S3_PORT=19042
S3_ENDPOINT="http://127.0.0.1:${S3_PORT}"
S3_AK="AKIA_E2E_SHARDVEIL"
S3_SK="SECRET_E2E_SHARDVEIL_KEY_2026"
S3_BUCKET="telemetry-e2e"

echo "==> [2/9] Starting primary shardveil-s3 zero-knowledge S3 relay on ${S3_ENDPOINT}..."
"$S3_BIN" \
  --listen "127.0.0.1:${S3_PORT}" \
  --data-dir "$TMP_DIR/s3-data" \
  --access-key "$S3_AK" \
  --secret-key "$S3_SK" \
  --bucket "$S3_BUCKET" \
  >"$TMP_DIR/s3.log" 2>&1 &
PIDS+=($!)
wait_s3 "$S3_ENDPOINT"

ALICE_CFG="$TMP_DIR/alice-cfg"
BOB_CFG="$TMP_DIR/bob-cfg"
mkdir -p "$ALICE_CFG" "$BOB_CFG"

ALICE_OUT="$(SHARDVEIL_CONFIG_DIR="$ALICE_CFG" "$AGENT_BIN" init)"
BOB_OUT="$(SHARDVEIL_CONFIG_DIR="$BOB_CFG" "$AGENT_BIN" init)"

ALICE_PIN="$(echo "$ALICE_OUT" | awk -F' : ' '/Fingerprint/{print $2}')"
ALICE_PUB="$(echo "$ALICE_OUT" | awk -F' : ' '/Public Line/{print $2}')"
BOB_PIN="$(echo "$BOB_OUT" | awk -F' : ' '/Fingerprint/{print $2}')"
BOB_PUB="$(echo "$BOB_OUT" | awk -F' : ' '/Public Line/{print $2}')"

SHARDVEIL_CONFIG_DIR="$ALICE_CFG" "$AGENT_BIN" channel add ops \
  --endpoint "$S3_ENDPOINT" \
  --bucket "$S3_BUCKET" \
  --access-key "$S3_AK" \
  --secret-key "$S3_SK" \
  --namespace "edge/v2" \
  --peer "$BOB_PUB" \
  --pin "$BOB_PIN" \
  --psk "e2e-hybrid-psk-2026" \
  --mode balanced \
  --pacing performance >/dev/null

PAIR_URI="$(SHARDVEIL_CONFIG_DIR="$ALICE_CFG" "$AGENT_BIN" channel uri ops)"
SHARDVEIL_CONFIG_DIR="$BOB_CFG" "$AGENT_BIN" channel add ops \
  --uri "$PAIR_URI" \
  --access-key "$S3_AK" \
  --secret-key "$S3_SK" \
  --namespace "edge/v2" \
  --mode balanced \
  --pacing balanced >/dev/null

echo "==> [3/9] Testing smooth migration across ALL 5 .idex magic headers (IDEX1 -> U5SV1 -> IDX5A -> SV5MP -> U5S2C)..."
for magic in IDEX1 U5SV1 IDX5A SV5MP U5S2C; do
  RECEIPT="$(SHARDVEIL_CONFIG_DIR="$ALICE_CFG" "$AGENT_BIN" send ops "hello-under-${magic}" --magic "$magic" --note "step-${magic}" --json)"
  echo "$RECEIPT" | grep -q "\"idex_magic\":\"${magic}\""
  echo "$RECEIPT" | grep -q '"total_shards_sent":12'
  echo "$RECEIPT" | grep -q '"real_shards":8'
  echo "$RECEIPT" | grep -q '"decoy_shards":4'

  RECV_OUT="$(SHARDVEIL_CONFIG_DIR="$BOB_CFG" "$AGENT_BIN" recv ops --json)"
  echo "$RECV_OUT" | grep -q "\"magic\":\"${magic}\""
  echo "$RECV_OUT" | grep -q "\"body\":\"hello-under-${magic}\""
  echo "$RECV_OUT" | grep -q '"shards_fetched":12'
  echo "$RECV_OUT" | grep -q '"decoys_verified":4'
  echo "    [OK] Magic ${magic}: 8 real + 4 decoy = 12 (N-1) shards verified!"
done

INSP="$(SHARDVEIL_CONFIG_DIR="$BOB_CFG" "$AGENT_BIN" inspect ops)"
echo "$INSP" | grep -q "5-Byte Magic    : U5S2C"
echo "$INSP" | grep -q "8 real + 0 rs + 4 decoy = 12 (N-1), N=13"

echo "==> [4/9] Testing default zero-sharding (direct 1+0+0), minimal sharding (lite 2+0+1), private plaintext (--no-encrypt) & file drop..."
SHARDVEIL_CONFIG_DIR="$ALICE_CFG" "$AGENT_BIN" channel add fastpriv \
  --endpoint "$S3_ENDPOINT" --bucket "$S3_BUCKET" \
  --access-key "$S3_AK" --secret-key "$S3_SK" \
  --namespace "priv/direct" --peer "$BOB_PUB" --pin "$BOB_PIN" >/dev/null
SHARDVEIL_CONFIG_DIR="$BOB_CFG" "$AGENT_BIN" channel add fastpriv \
  --endpoint "$S3_ENDPOINT" --bucket "$S3_BUCKET" \
  --access-key "$S3_AK" --secret-key "$S3_SK" \
  --namespace "priv/direct" --peer "$ALICE_PUB" --pin "$ALICE_PIN" >/dev/null

# Default channel is direct (1+0+0, encrypted U5SV1)
DIRECT_REC="$(SHARDVEIL_CONFIG_DIR="$ALICE_CFG" "$AGENT_BIN" send fastpriv "hello-direct-1-shard" --json)"
echo "$DIRECT_REC" | grep -q '"total_shards_sent":1'
echo "$DIRECT_REC" | grep -q '"encryption":"u5sv1"'
# Dynamically override to lite (2+0+1) on the same channel!
LITE_REC="$(SHARDVEIL_CONFIG_DIR="$ALICE_CFG" "$AGENT_BIN" send fastpriv "hello-lite-2-plus-1" --mode lite --json)"
echo "$LITE_REC" | grep -q '"total_shards_sent":3'
echo "$LITE_REC" | grep -q '"real_shards":2'
echo "$LITE_REC" | grep -q '"decoy_shards":1'
FAST_RECV="$(SHARDVEIL_CONFIG_DIR="$BOB_CFG" "$AGENT_BIN" recv fastpriv --json)"
echo "$FAST_RECV" | grep -q '"body":"hello-direct-1-shard"'
echo "$FAST_RECV" | grep -q '"body":"hello-lite-2-plus-1"'

# Private-bucket plaintext channel (--no-encrypt)
SHARDVEIL_CONFIG_DIR="$ALICE_CFG" "$AGENT_BIN" channel add rawpriv \
  --endpoint "$S3_ENDPOINT" --bucket "$S3_BUCKET" \
  --access-key "$S3_AK" --secret-key "$S3_SK" \
  --namespace "priv/raw" --peer "$BOB_PUB" --pin "$BOB_PIN" --no-encrypt >/dev/null
SHARDVEIL_CONFIG_DIR="$BOB_CFG" "$AGENT_BIN" channel add rawpriv \
  --endpoint "$S3_ENDPOINT" --bucket "$S3_BUCKET" \
  --access-key "$S3_AK" --secret-key "$S3_SK" \
  --namespace "priv/raw" --peer "$ALICE_PUB" --pin "$ALICE_PIN" --no-encrypt >/dev/null
RAW_REC="$(SHARDVEIL_CONFIG_DIR="$ALICE_CFG" "$AGENT_BIN" send rawpriv "hello-private-plaintext" --json)"
echo "$RAW_REC" | grep -q '"total_shards_sent":1'
echo "$RAW_REC" | grep -q '"encryption":"none"'
RAW_RECV="$(SHARDVEIL_CONFIG_DIR="$BOB_CFG" "$AGENT_BIN" recv rawpriv --json)"
echo "$RAW_RECV" | grep -q '"body":"hello-private-plaintext"'
echo "$RAW_RECV" | grep -q '"encryption":"none"'
echo "    [OK] Default direct (1+0+0), dynamic lite (2+0+1), and private --no-encrypt verified!"

dd if=/dev/urandom of="$TMP_DIR/sample.bin" bs=1024 count=24 2>/dev/null
ORIG_HASH="$(hash_file "$TMP_DIR/sample.bin")"
SHARDVEIL_CONFIG_DIR="$ALICE_CFG" "$AGENT_BIN" send ops --file "$TMP_DIR/sample.bin" >/dev/null
mkdir -p "$TMP_DIR/received"
SHARDVEIL_CONFIG_DIR="$BOB_CFG" "$AGENT_BIN" recv ops --out-dir "$TMP_DIR/received" >/dev/null
RECV_HASH="$(hash_file "$TMP_DIR/received/sample.bin")"
if [ "$ORIG_HASH" != "$RECV_HASH" ]; then
  echo "ERROR: received file SHA256 mismatch!" >&2
  exit 1
fi
echo "    [OK] Encrypted 24 KiB file round-trip checksum matched."

echo "==> [5/9] Testing custom bijective codebook generation & channel..."
CUSTOM_CB="$TMP_DIR/custom-cb.json"
"$AGENT_BIN" codebook generate --name "e2e-custom-dict" --out "$CUSTOM_CB" >/dev/null
SHARDVEIL_CONFIG_DIR="$ALICE_CFG" "$AGENT_BIN" channel add custom \
  --endpoint "$S3_ENDPOINT" --bucket "$S3_BUCKET" \
  --access-key "$S3_AK" --secret-key "$S3_SK" \
  --namespace "custom-cb" --peer "$BOB_PUB" --codebook "$CUSTOM_CB" --pacing performance >/dev/null
SHARDVEIL_CONFIG_DIR="$BOB_CFG" "$AGENT_BIN" channel add custom \
  --endpoint "$S3_ENDPOINT" --bucket "$S3_BUCKET" \
  --access-key "$S3_AK" --secret-key "$S3_SK" \
  --namespace "custom-cb" --peer "$ALICE_PUB" --codebook "$CUSTOM_CB" --pacing balanced >/dev/null
SHARDVEIL_CONFIG_DIR="$ALICE_CFG" "$AGENT_BIN" send custom "custom-dictionary-secret" >/dev/null
SHARDVEIL_CONFIG_DIR="$BOB_CFG" "$AGENT_BIN" recv custom | grep -q "custom-dictionary-secret"
echo "    [OK] Custom hybrid assembly codebook verified."

echo "==> [6/9] Testing 3-Cloud Multi-Bucket Horizontal Routing + Reed-Solomon(8+4) Live Cloud Outage Failover..."
C1_PORT=19051
C2_PORT=19052
C3_PORT=19053
"$S3_BIN" --listen "127.0.0.1:${C1_PORT}" --ephemeral --access-key AK1 --secret-key SK1 --bucket aws-sim >"$TMP_DIR/c1.log" 2>&1 &
C1_PID=$!
PIDS+=($C1_PID)
"$S3_BIN" --listen "127.0.0.1:${C2_PORT}" --ephemeral --access-key AK2 --secret-key SK2 --bucket r2-sim >"$TMP_DIR/c2.log" 2>&1 &
PIDS+=($!)
"$S3_BIN" --listen "127.0.0.1:${C3_PORT}" --ephemeral --access-key AK3 --secret-key SK3 --bucket minio-sim >"$TMP_DIR/c3.log" 2>&1 &
PIDS+=($!)
wait_s3 "http://127.0.0.1:${C1_PORT}"
wait_s3 "http://127.0.0.1:${C2_PORT}"
wait_s3 "http://127.0.0.1:${C3_PORT}"

for cfg_pair in "${ALICE_CFG}:${BOB_PUB}" "${BOB_CFG}:${ALICE_PUB}"; do
  cfg="${cfg_pair%%:*}"
  peer_pub="${cfg_pair#*:}"
  SHARDVEIL_CONFIG_DIR="$cfg" "$AGENT_BIN" channel add tricloud \
    --endpoint "http://127.0.0.1:${C1_PORT}" --bucket aws-sim --access-key AK1 --secret-key SK1 \
    --namespace "ha/multi" --peer "$peer_pub" \
    --real-shards 8 --rs-parity 4 --decoy-shards 4 --routing keyed-spread --pacing performance >/dev/null
  SHARDVEIL_CONFIG_DIR="$cfg" "$AGENT_BIN" channel add-bucket tricloud \
    --label cf-r2 --endpoint "http://127.0.0.1:${C2_PORT}" --bucket r2-sim --access-key AK2 --secret-key SK2 >/dev/null
  SHARDVEIL_CONFIG_DIR="$cfg" "$AGENT_BIN" channel add-bucket tricloud \
    --label minio-eu --endpoint "http://127.0.0.1:${C3_PORT}" --bucket minio-sim --access-key AK3 --secret-key SK3 >/dev/null
done

MC_RECEIPT="$(SHARDVEIL_CONFIG_DIR="$ALICE_CFG" "$AGENT_BIN" send tricloud "survives-entire-cloud-outage" --json)"
echo "$MC_RECEIPT" | grep -q '"total_shards_sent":16'
echo "$MC_RECEIPT" | grep -q '"rs_parity_shards":4'
echo "$MC_RECEIPT" | grep -q '"buckets_used":3'
echo "$MC_RECEIPT" | grep -q '"idex_mirrors_written":3'

echo "    Simulating TOTAL outage of primary cloud bucket (SIGKILL cloud-1 pid=${C1_PID})..."
kill -9 "$C1_PID" 2>/dev/null || true
wait "$C1_PID" 2>/dev/null || true

MC_RECV="$(SHARDVEIL_CONFIG_DIR="$BOB_CFG" "$AGENT_BIN" recv tricloud --json)"
echo "$MC_RECV" | grep -q '"body":"survives-entire-cloud-outage"'
echo "$MC_RECV" | grep -q '"missing_or_corrupt":4'
echo "    [OK] Primary S3 cloud killed completely; Bob failed over .idex mirror & healed 4 lost shards via Reed-Solomon!"

echo "==> [7/9] Testing live E2E TCP-over-S3 covert tunnel..."
ECHO_PORT=19088
TUNNEL_PORT=19089

python3 -u - "$ECHO_PORT" <<'PY' >"$TMP_DIR/echo.log" 2>&1 &
import socket, sys
port = int(sys.argv[1])
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", port))
s.listen(5)
while True:
    conn, _ = s.accept()
    data = conn.recv(4096)
    if data:
        conn.sendall(b"ECHO:" + data)
    conn.close()
PY
PIDS+=($!)

SHARDVEIL_CONFIG_DIR="$BOB_CFG" "$AGENT_BIN" tunnel-server ops --target "127.0.0.1:${ECHO_PORT}" --pacing performance >"$TMP_DIR/tsrv.log" 2>&1 &
PIDS+=($!)
SHARDVEIL_CONFIG_DIR="$ALICE_CFG" "$AGENT_BIN" tunnel-client ops --listen "127.0.0.1:${TUNNEL_PORT}" --pacing performance >"$TMP_DIR/tcli.log" 2>&1 &
PIDS+=($!)
sleep 1

TUNNEL_REPLY="$(python3 - "$TUNNEL_PORT" <<'PY'
import socket, sys
port = int(sys.argv[1])
s = socket.create_connection(("127.0.0.1", port), timeout=10)
s.settimeout(10)
s.sendall(b"shardveil-tcp-over-s3-ok")
resp = s.recv(4096)
s.close()
print(resp.decode("utf-8"))
PY
)"
if [ "$TUNNEL_REPLY" != "ECHO:shardveil-tcp-over-s3-ok" ]; then
  echo "ERROR: unexpected tunnel reply: '$TUNNEL_REPLY'" >&2
  exit 1
fi
echo "    [OK] Live TCP-over-S3 E2E tunnel verified: $TUNNEL_REPLY"

echo "==> [8/9] Testing live Mixed SOCKS5 + HTTP/HTTPS CONNECT Covert Traffic Proxy over S3..."
WEB_PORT=19090
PROXY_PORT=19091

python3 -u - "$WEB_PORT" <<'PY' >"$TMP_DIR/web.log" 2>&1 &
import http.server, socketserver, sys
port = int(sys.argv[1])
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = f"PROXY_OK:{self.path}".encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        pass
class ReusableTCPServer(socketserver.TCPServer):
    allow_reuse_address = True
with ReusableTCPServer(("127.0.0.1", port), Handler) as httpd:
    httpd.serve_forever()
PY
PIDS+=($!)

SHARDVEIL_CONFIG_DIR="$BOB_CFG" "$AGENT_BIN" proxy-server ops --mode turbo --pacing performance >"$TMP_DIR/psrv.log" 2>&1 &
PIDS+=($!)
SHARDVEIL_CONFIG_DIR="$ALICE_CFG" "$AGENT_BIN" proxy-client ops \
  --listen "127.0.0.1:${PROXY_PORT}" \
  --auth "svuser:svpass" \
  --mode turbo --pacing performance >"$TMP_DIR/pcli.log" 2>&1 &
PIDS+=($!)
sleep 1

# 8a. SOCKS5 with RFC 1929 auth + remote hostname resolution (`socks5h://`, `--noproxy ""` forces proxy even for 127.0.0.1)
SOCKS_OUT="$(curl --noproxy "" -fsS --max-time 20 --socks5-hostname "127.0.0.1:${PROXY_PORT}" --proxy-user "svuser:svpass" "http://127.0.0.1:${WEB_PORT}/via-socks5h")"
test "$SOCKS_OUT" = "PROXY_OK:/via-socks5h"

# 8b. Plain HTTP proxy with Basic Proxy-Authorization
HTTP_OUT="$(curl --noproxy "" -fsS --max-time 20 -x "http://svuser:svpass@127.0.0.1:${PROXY_PORT}" "http://127.0.0.1:${WEB_PORT}/via-http-proxy")"
test "$HTTP_OUT" = "PROXY_OK:/via-http-proxy"

# 8c. HTTP CONNECT tunnel (`curl -p / --proxytunnel`, same path used by HTTPS / TLS)
CONNECT_OUT="$(curl --noproxy "" -fsS --max-time 20 -p -x "http://svuser:svpass@127.0.0.1:${PROXY_PORT}" "http://127.0.0.1:${WEB_PORT}/via-http-connect")"
test "$CONNECT_OUT" = "PROXY_OK:/via-http-connect"

# 8d. Wrong proxy credentials MUST be rejected with HTTP 407
BAD_CODE="$(curl --noproxy "" -s -o /dev/null -w '%{http_code}' --max-time 10 -x "http://svuser:wrong@127.0.0.1:${PROXY_PORT}" "http://127.0.0.1:${WEB_PORT}/denied")"
test "$BAD_CODE" = "407"
echo "    [OK] Live Mixed Traffic Proxy verified: SOCKS5h + HTTP Proxy + HTTP CONNECT + Auth 407 guard!"

echo "==> [9/9] Testing Entry 1C Self-Hosted SS-over-WS Server + Cross-Platform Desktop Client (shardveil-desktop)..."
SS_PORT=19092
UI_PORT=19093
DT_PROXY_PORT=19094
DT_BAD_PORT=19095
SS_PASS="e2e-ss-aead-2026"

"$AGENT_BIN" ss-server \
  --listen "127.0.0.1:${SS_PORT}" \
  --path "/ss" \
  --ss-password "$SS_PASS" >"$TMP_DIR/ss-srv.log" 2>&1 &
PIDS+=($!)

SHARDVEIL_HOME="$TMP_DIR/desktop-home" "$DESKTOP_BIN" \
  --ui-listen "127.0.0.1:${UI_PORT}" \
  --no-browser >"$TMP_DIR/desktop.log" 2>&1 &
PIDS+=($!)

for _ in $(seq 1 40); do
  if curl --noproxy "*" -fsS "http://127.0.0.1:${SS_PORT}/_shardveil/healthz" >/dev/null 2>&1 \
    && curl --noproxy "*" -fsS "http://127.0.0.1:${UI_PORT}/api/status" >/dev/null 2>&1; then
    break
  fi
  sleep 0.15
done

# Verify embedded SPA HTML & offline SVG QR + SIP003 ss:// export
UI_HTML="$(curl --noproxy "*" -fsS "http://127.0.0.1:${UI_PORT}/")"
grep -q "ShardVeil" <<<"$UI_HTML"
EXP_JSON="$(curl --noproxy "*" -fsS -X POST -H "Content-Type: application/json" \
  -d "{\"ss_ws_url\":\"wss://sv.example.com/ss\",\"ss_password\":\"${SS_PASS}\",\"tag\":\"ShardVeil-E2E\"}" \
  "http://127.0.0.1:${UI_PORT}/api/ss-export")"
grep -q '"ss_uri":"ss://' <<<"$EXP_JSON"
grep -q 'v2ray-plugin' <<<"$EXP_JSON"
grep -q '<svg' <<<"$EXP_JSON"

# Connect Desktop client in Entry 1C mode -> local ss-server
CONN_OK="$(curl --noproxy "*" -fsS -X POST -H "Content-Type: application/json" \
  -d "{\"mode\":\"ss_ws\",\"ss_ws_url\":\"ws://127.0.0.1:${SS_PORT}/ss\",\"ss_password\":\"${SS_PASS}\",\"listen_addr\":\"127.0.0.1:${DT_PROXY_PORT}\"}" \
  "http://127.0.0.1:${UI_PORT}/api/connect")"
grep -q '"running":true' <<<"$CONN_OK"
sleep 0.3

SS_S5_OUT="$(curl --noproxy "" -fsS --max-time 10 --socks5-hostname "127.0.0.1:${DT_PROXY_PORT}" "http://127.0.0.1:${WEB_PORT}/via-ss-1c-socks5")"
test "$SS_S5_OUT" = "PROXY_OK:/via-ss-1c-socks5"
SS_HTTP_OUT="$(curl --noproxy "" -fsS --max-time 10 -x "http://127.0.0.1:${DT_PROXY_PORT}" "http://127.0.0.1:${WEB_PORT}/via-ss-1c-http")"
test "$SS_HTTP_OUT" = "PROXY_OK:/via-ss-1c-http"

# Wrong Shadowsocks password MUST fail AEAD authentication
CONN_BAD="$(curl --noproxy "*" -fsS -X POST -H "Content-Type: application/json" \
  -d "{\"mode\":\"ss_ws\",\"ss_ws_url\":\"ws://127.0.0.1:${SS_PORT}/ss\",\"ss_password\":\"wrong-pass\",\"listen_addr\":\"127.0.0.1:${DT_BAD_PORT}\"}" \
  "http://127.0.0.1:${UI_PORT}/api/connect")"
grep -q '"running":true' <<<"$CONN_BAD"
sleep 0.3
if curl --noproxy "" -fsS --max-time 4 --socks5-hostname "127.0.0.1:${DT_BAD_PORT}" "http://127.0.0.1:${WEB_PORT}/must-fail" >/dev/null 2>&1; then
  echo "ERROR: wrong Shadowsocks password unexpectedly succeeded!" >&2
  exit 1
fi

DISC_OK="$(curl --noproxy "*" -fsS -X POST -H "Content-Type: application/json" -d '{}' \
  "http://127.0.0.1:${UI_PORT}/api/disconnect")"
grep -q '"running":false' <<<"$DISC_OK"
echo "    [OK] Entry 1C ss-server + shardveil-desktop SPA/QR/SOCKS5/HTTP + AEAD wrong-password guard verified!"

echo "==> All 9 live ShardVeil E2E integration suites PASSED!"
