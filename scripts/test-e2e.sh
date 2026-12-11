#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

echo "==> Building shardveil & shardveil-s3 binaries..."
cargo build --bins

S3_BIN="$ROOT_DIR/target/debug/shardveil-s3"
AGENT_BIN="$ROOT_DIR/target/debug/shardveil"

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

S3_PORT=19042
S3_ENDPOINT="http://127.0.0.1:${S3_PORT}"
S3_AK="AKIA_E2E_SHARDVEIL"
S3_SK="SECRET_E2E_SHARDVEIL_KEY_2026"
S3_BUCKET="telemetry-e2e"

echo "==> Starting shardveil-s3 zero-knowledge S3 relay on ${S3_ENDPOINT}..."
"$S3_BIN" \
  --listen "127.0.0.1:${S3_PORT}" \
  --data-dir "$TMP_DIR/s3-data" \
  --access-key "$S3_AK" \
  --secret-key "$S3_SK" \
  --bucket "$S3_BUCKET" \
  >"$TMP_DIR/s3.log" 2>&1 &
PIDS+=($!)

for _ in $(seq 1 30); do
  if curl -fsS "${S3_ENDPOINT}/_shardveil/healthz" >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done
curl -fsS "${S3_ENDPOINT}/_shardveil/healthz" | grep -q "ok"

ALICE_CFG="$TMP_DIR/alice-cfg"
BOB_CFG="$TMP_DIR/bob-cfg"
mkdir -p "$ALICE_CFG" "$BOB_CFG"

echo "==> Initializing Alice & Bob Ed25519+X25519 identities..."
ALICE_OUT="$(SHARDVEIL_CONFIG_DIR="$ALICE_CFG" "$AGENT_BIN" init)"
BOB_OUT="$(SHARDVEIL_CONFIG_DIR="$BOB_CFG" "$AGENT_BIN" init)"

ALICE_PIN="$(echo "$ALICE_OUT" | awk -F' : ' '/Fingerprint/{print $2}')"
ALICE_PUB="$(echo "$ALICE_OUT" | awk -F' : ' '/Public Line/{print $2}')"
BOB_PIN="$(echo "$BOB_OUT" | awk -F' : ' '/Fingerprint/{print $2}')"
BOB_PUB="$(echo "$BOB_OUT" | awk -F' : ' '/Public Line/{print $2}')"

echo "    Alice pin: $ALICE_PIN"
echo "    Bob   pin: $BOB_PIN"

echo "==> Configuring paired channel on Alice & importing via shardveil:// URI on Bob..."
SHARDVEIL_CONFIG_DIR="$ALICE_CFG" "$AGENT_BIN" channel add ops \
  --endpoint "$S3_ENDPOINT" \
  --bucket "$S3_BUCKET" \
  --access-key "$S3_AK" \
  --secret-key "$S3_SK" \
  --namespace "edge/v2" \
  --peer "$BOB_PUB" \
  --pin "$BOB_PIN" \
  --psk "e2e-hybrid-psk-2026" \
  --pacing performance

PAIR_URI="$(SHARDVEIL_CONFIG_DIR="$ALICE_CFG" "$AGENT_BIN" channel uri ops)"
echo "    Exported pairing URI: ${PAIR_URI:0:60}..."

SHARDVEIL_CONFIG_DIR="$BOB_CFG" "$AGENT_BIN" channel add ops \
  --uri "$PAIR_URI" \
  --access-key "$S3_AK" \
  --secret-key "$S3_SK" \
  --namespace "edge/v2" \
  --pacing balanced

echo "==> Testing smooth migration across ALL 5 .idex magic headers (IDEX1 -> U5SV1 -> IDX5A -> SV5MP -> U5S2C)..."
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

echo "==> Inspecting live .idex atomic pointer..."
INSP="$(SHARDVEIL_CONFIG_DIR="$BOB_CFG" "$AGENT_BIN" inspect ops)"
echo "$INSP" | grep -q "5-Byte Magic    : U5S2C"
echo "$INSP" | grep -q "8 real + 4 decoy = 12 (N-1), N=13"

hash_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

echo "==> Testing encrypted file drop with BLAKE3 verification..."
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

echo "==> Testing custom bijective codebook generation & channel..."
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

echo "==> Testing live E2E TCP-over-S3 covert tunnel..."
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

echo "==> All live ShardVeil E2E checks PASSED!"
