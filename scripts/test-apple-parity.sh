#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

if [ -z "${DEVELOPER_DIR:-}" ] && [ "$(xcode-select -p 2>/dev/null || true)" = "/Library/Developer/CommandLineTools" ] && [ -d "/Applications/Xcode.app/Contents/Developer" ]; then
  export DEVELOPER_DIR="/Applications/Xcode.app/Contents/Developer"
fi

echo "==> [Apple Parity 1/5] Building Rust shardveil & shardveil-s3..."
cargo build --bins

S3_BIN="$ROOT_DIR/target/debug/shardveil-s3"
AGENT_BIN="$ROOT_DIR/target/debug/shardveil"

TMP_DIR="$(mktemp -d /tmp/shardveil-apple-parity.XXXXXX)"
S3_PID=""
cleanup() {
  if [ -n "$S3_PID" ]; then
    kill "$S3_PID" 2>/dev/null || true
    wait "$S3_PID" 2>/dev/null || true
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

S3_PORT=19142
S3_ENDPOINT="http://127.0.0.1:${S3_PORT}"
S3_AK="AKIA_APPLE_PARITY"
S3_SK="SECRET_APPLE_PARITY_KEY_2026"
S3_BUCKET="apple-interop"
CHANNEL_ID="p2p-parity"
NS="interop"
PSK="hybrid-pq-apple-rust-2026"

echo "==> [Apple Parity 2/5] Starting local test S3 relay on ${S3_ENDPOINT}..."
"$S3_BIN" \
  --listen "127.0.0.1:${S3_PORT}" \
  --data-dir "$TMP_DIR/s3-data" \
  --access-key "$S3_AK" \
  --secret-key "$S3_SK" \
  --bucket "$S3_BUCKET" \
  >"$TMP_DIR/s3.log" 2>&1 &
S3_PID=$!

for _ in $(seq 1 40); do
  if curl -fsS "${S3_ENDPOINT}/_shardveil/healthz" >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done

RUST_CFG="$TMP_DIR/rust-cfg"
SWIFT_CFG="$TMP_DIR/swift-cfg"
mkdir -p "$RUST_CFG" "$SWIFT_CFG"

# Fixed deterministic 32-byte base64 seed for the Swift companion peer
SWIFT_SEED_B64="ERERERERERERERERERERERERERERERERERERERERERE="

RUST_OUT="$(SHARDVEIL_CONFIG_DIR="$RUST_CFG" "$AGENT_BIN" init)"
SWIFT_OUT="$(SHARDVEIL_CONFIG_DIR="$SWIFT_CFG" "$AGENT_BIN" init --seed-b64 "$SWIFT_SEED_B64")"

RUST_PUB="$(echo "$RUST_OUT" | awk -F' : ' '/Public Line/{print $2}')"
SWIFT_PIN="$(echo "$SWIFT_OUT" | awk -F' : ' '/Fingerprint/{print $2}')"
SWIFT_PUB="$(echo "$SWIFT_OUT" | awk -F' : ' '/Public Line/{print $2}')"

SHARDVEIL_CONFIG_DIR="$RUST_CFG" "$AGENT_BIN" channel add "$CHANNEL_ID" \
  --provider custom \
  --endpoint "$S3_ENDPOINT" \
  --bucket "$S3_BUCKET" \
  --access-key "$S3_AK" \
  --secret-key "$S3_SK" \
  --namespace "$NS" \
  --peer "$SWIFT_PUB" \
  --pin "$SWIFT_PIN" \
  --psk "$PSK" \
  --pacing performance >/dev/null

echo "==> [Apple Parity 3/5] Sending Epoch 1 (8+4), Epoch 2 (8+4+4 RS + DEFLATE) & Private Direct Plaintext from Rust CLI..."
SHARDVEIL_CONFIG_DIR="$RUST_CFG" "$AGENT_BIN" send "$CHANNEL_ID" \
  "Hello from Rust CLI (8+4)!" \
  --mode balanced --pacing performance --magic SV5MP >/dev/null

RUST_RS_MSG="$(python3 -c 'print("Rust->Swift RS(8+4+4) + RFC1951 DEFLATE parity! " * 30, end="")')"
SHARDVEIL_CONFIG_DIR="$RUST_CFG" "$AGENT_BIN" send "$CHANNEL_ID" \
  "$RUST_RS_MSG" \
  --mode resilient --pacing performance --magic SV5MP >/dev/null

PLAIN_NS="interop-plain"
SHARDVEIL_CONFIG_DIR="$RUST_CFG" "$AGENT_BIN" channel add "${CHANNEL_ID}-plain" \
  --provider custom \
  --endpoint "$S3_ENDPOINT" \
  --bucket "$S3_BUCKET" \
  --access-key "$S3_AK" \
  --secret-key "$S3_SK" \
  --namespace "$PLAIN_NS" \
  --peer "$SWIFT_PUB" \
  --pin "$SWIFT_PIN" \
  --mode direct \
  --no-encrypt >/dev/null
SHARDVEIL_CONFIG_DIR="$RUST_CFG" "$AGENT_BIN" send "${CHANNEL_ID}-plain" \
  "Hello from Rust CLI direct(1+0+0) plaintext!" >/dev/null

echo "==> [Apple Parity 4/5] Running Swift ShardVeilKit unit tests + Live Rust<->Swift Interop..."
(
  cd "$ROOT_DIR/apple/ShardVeilKit"
  SHARDVEIL_INTEROP_ENDPOINT="$S3_ENDPOINT" \
  SHARDVEIL_INTEROP_BUCKET="$S3_BUCKET" \
  SHARDVEIL_INTEROP_ACCESS_KEY="$S3_AK" \
  SHARDVEIL_INTEROP_SECRET_KEY="$S3_SK" \
  SHARDVEIL_INTEROP_SWIFT_SEED="$SWIFT_SEED_B64" \
  SHARDVEIL_INTEROP_RUST_PEER="$RUST_PUB" \
  SHARDVEIL_INTEROP_CHANNEL="$CHANNEL_ID" \
  SHARDVEIL_INTEROP_NS="$NS" \
  SHARDVEIL_INTEROP_PSK="$PSK" \
  SHARDVEIL_INTEROP_PLAIN_NS="$PLAIN_NS" \
  swift test
)

echo "==> [Apple Parity 5/5] Verifying Rust CLI decodes Swift Epoch 3 (RS 8+4+4 + U5S2C) & Swift direct(1+0+0) plaintext..."
EXPECTED_SWIFT_MSG="$(python3 -c 'print("Swift->Rust RS(8+4+4) + U5S2C + CryptoKit parity! " * 30, end="")')"
RECV_OUT="$(SHARDVEIL_CONFIG_DIR="$RUST_CFG" "$AGENT_BIN" recv "$CHANNEL_ID" --from-epoch 2 --pacing performance --json)"
echo "$RECV_OUT" | grep -Fq "$EXPECTED_SWIFT_MSG"

PLAIN_OUT="$(SHARDVEIL_CONFIG_DIR="$RUST_CFG" "$AGENT_BIN" recv "${CHANNEL_ID}-plain" --from-epoch 1 --json)"
echo "$PLAIN_OUT" | grep -Fq "Hello from Swift direct(1+0+0) plaintext!"
echo "$PLAIN_OUT" | grep -Fq '"encryption":"none"'

echo "✅ ALL RUST <-> SWIFT PARITY & LIVE INTEROP TESTS PASSED!"
