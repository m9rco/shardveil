<script setup lang="ts">
import { computed, ref } from "vue";
import { useData } from "vitepress";

interface Stage {
  id: string;
  step: string;
  name: string;
  tag: string;
  summary: string;
  details: string[];
}

const { lang } = useData();
const isEn = computed(() => lang.value.startsWith("en"));

const stages = computed<Stage[]>(() =>
  isEn.value
    ? [
        {
          id: "u5sv1",
          step: "01",
          name: "U5SV1 Double-Layer AEAD",
          tag: "AES-256-GCM + ChaCha20-Poly1305",
          summary:
            "Per-envelope ephemeral X25519 + static mutual X25519 + optional PSK expand via HKDF-SHA256 into two independent cipher keys and nonces.",
          details: [
            "Layer 1 (AES-256-GCM): Protects sender Ed25519 key, inner signature, timestamp, transparent RFC 1951 DEFLATE compression, and random padding.",
            "Layer 2 (ChaCha20-Poly1305): Authenticates and encrypts the 76B U5SV1 header + inner ciphertext for defense-in-depth across two cipher families.",
          ],
        },
        {
          id: "aont",
          step: "02",
          name: "All-or-Nothing Transform (AONT)",
          tag: "BLAKE3 XOF · +40B",
          summary: "Masks the entire U5SV1 envelope with a fresh 256-bit package key and appends T = K_pkg XOR BLAKE3(C).",
          details: [
            "Even capturing 7 of 8 real shards (or missing a single byte) prevents computing BLAKE3(C) -> 0 bits leaked.",
            "Hides the U5SV1 magic and ephemeral X25519 public key completely from S3 storage and network observers.",
          ],
        },
        {
          id: "stripe",
          step: "03",
          name: "Stripe Interleaving + Optional RS + Decoys",
          tag: "8 Real [+ P RS] + 4 Decoy",
          summary:
            "Scatters 64B stripes across 8 real shards using keyed Fisher-Yates permutations, plus optional GF(2^8) Reed-Solomon parity shards and 4 uniform decoys.",
          details: [
            "All N-1 shards pad to an identical byte quantum (e.g. 16 KiB / 4 KiB / 256 B) to erase payload length fingerprints.",
            "RS(8+4) heals up to 4 missing/corrupted coded shards (including a full cloud outage) while keeping < K=8 zero-leakage.",
          ],
        },
        {
          id: "codebook",
          step: "04",
          name: "Hybrid Assembly Codebook",
          tag: "Built-in 16 Bijective S-Box Pages",
          summary:
            "Ships with a ready-to-use lexical & binary camouflage dictionary (realistic S3 keys, MIME types, 8 container tags, 16 bijective 256B S-box pages) plus custom JSON support.",
          details: [
            "Disguises shards as ordinary cloud assets like assets/chunks/...dat and telemetry/v2/batches/...parquet.",
            "Every shard carries an 8B keyed BLAKE3 trailer for instant per-shard tamper detection.",
          ],
        },
        {
          id: "routing",
          step: "05",
          name: "Multi-Cloud Routing & Dynamic AIMD",
          tag: "KeyedSpread + AIMD + Cost Guard",
          summary:
            "Spreads coded and decoy shards evenly across 1..M cloud S3 buckets with shuffled concurrency, jitter pacing, AIMD anti-throttling, and 60s byte budgets.",
          details: [
            "Across 3 clouds, every provider holds at most 4 coded shards (< K=8) — single-cloud compromise yields zero plaintext.",
            "Automatic 429/503 multiplicative decrease + 304 Not Modified zero-egress idle polling prevents cloud bills & bans.",
          ],
        },
        {
          id: "idex",
          step: "06",
          name: "Five-Magic-Header Atomic Pointer (.idex)",
          tag: "U5SV1 · IDEX1 · IDX5A · SV5MP · U5S2C",
          summary:
            "Commits .idex via lock-free S3 conditional CAS (If-Match / If-None-Match) after all N-1 shards land, with automatic multi-cloud mirroring.",
          details: [
            "Accepts all five 5-byte magics smoothly with prev_idex_hash anti-rollback chaining and an 8-epoch sliding catch-up ring.",
            "U5S2C supports forward-compatible TLV extensions (unknown non-critical skipped cleanly; unknown critical rejected safely).",
          ],
        },
      ]
    : [
        {
          id: "u5sv1",
          step: "01",
          name: "U5SV1 双层认证加密",
          tag: "AES-256-GCM + ChaCha20-Poly1305",
          summary: "每次发信独立临时 X25519 + 静态双向 X25519 + 可选 PSK，经 HKDF-SHA256 派生两套独立密钥与 Nonce。",
          details: [
            "Layer 1 (AES-256-GCM)：隐藏发件人 Ed25519 公钥、内层签名、时间戳、透明 DEFLATE 压缩与随机填充。",
            "Layer 2 (ChaCha20-Poly1305)：再次认证加密 76B U5SV1 头部与内层密文，单算法族受损仍安全。",
          ],
        },
        {
          id: "aont",
          step: "02",
          name: "AONT 全有或全无变换",
          tag: "BLAKE3 XOF · +40B",
          summary: "生成 256-bit 随机包密钥掩盖整个 U5SV1 密文，尾部存入 T = K_pkg XOR BLAKE3(C)。",
          details: [
            "中间人哪怕截获 7/8 个真分片或仅丢失 1 字节，都无法算出 BLAKE3(C)。",
            "U5SV1 魔术头与临时 X25519 公钥均隐藏在 AONT 内部，在线缆与 S3 上彻底不可见。",
          ],
        },
        {
          id: "stripe",
          step: "03",
          name: "条带交错 + 可选 RS 纠删 + 诱饵",
          tag: "8 真 [+ P RS] + 4 诱饵",
          summary: "每轮以密钥 Fisher-Yates 置换将 64B 条带交错打散写入 8 个真分片，可选生成 P 个 GF(2^8) Reed-Solomon 校验片与 4 个等长诱饵片。",
          details: [
            "所有 N-1 个分片严格对齐至统一大小量子（16 KiB / 4 KiB / 256 B），消除明文长度指纹。",
            "开启 RS(8+4) 后可无损自愈任意 4 个分片丢包、损坏或整云宕机，仍保持 <8 零泄露下界。",
          ],
        },
        {
          id: "codebook",
          step: "04",
          name: "混合组装字典 (Codebook)",
          tag: "默认内置 16 页双射 S-Box",
          summary: "开箱即用内置拟真 S3 对象路径/MIME 词典、8 种容器头与 16 张 256B 双射置换页，也支持自定义 JSON 字典。",
          details: [
            "对象路径拟态为 assets/chunks/...dat、telemetry/v2/batches/...parquet 等正常云资源。",
            "真片与诱饵片均附带 8B 密钥完整性尾部，任何主动篡改都能被即时发现。",
          ],
        },
        {
          id: "routing",
          step: "05",
          name: "多桶横向路由与动态 AIMD 护栏",
          tag: "KeyedSpread + AIMD + Cost Guard",
          summary: "按 KeyedSpread 将编码片与诱饵片均衡打散至 1..M 个异构云 S3 桶，配合有界并发、抖动限速与 60s 流量费用护栏。",
          details: [
            "三云部署下每家云厂商仅见 4 编码片 (< K=8)，单云沦陷零明文风险。",
            "遇 429/503 自动半减退避 + 304 Not Modified 零流量轮询，兼顾隐蔽性与云成本。",
          ],
        },
        {
          id: "idex",
          step: "06",
          name: "五魔术头原子指针 .idex",
          tag: "U5SV1 · IDEX1 · IDX5A · SV5MP · U5S2C",
          summary: "全部 N-1 分片落盘后，以 S3 条件写 (If-Match / If-None-Match) 原子提交 .idex，并可跨多云镜像。",
          details: [
            "平滑兼容五种 5 字节魔术头，内置 prev_idex_hash 防回滚链与 8 步滑动窗口历史环。",
            "U5S2C 支持可扩展 TLV，旧客户端平滑跳过非关键扩展，安全拒绝未知关键扩展。",
          ],
        },
      ]
);

const selectedId = ref<string>("u5sv1");
const activeStage = computed(() => stages.value.find((s) => s.id === selectedId.value) ?? stages.value[0]);
</script>

<template>
  <section class="sv-section">
    <h2 class="sv-section-title">{{ isEn ? "Six-Layer Covert Encryption Pipeline" : "六层隐蔽加密流水线" }}</h2>
    <p class="sv-section-sub">
      {{ isEn ? "Select any layer to inspect cryptographic primitives, wire overhead, and security guarantees." : "点击任意协议层查看密码学原语、字节开销与抗攻击保证。" }}
    </p>

    <div
      style="
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(165px, 1fr));
        gap: 0.65rem;
        margin-bottom: 1rem;
      "
    >
      <button
        v-for="s in stages"
        :key="s.id"
        type="button"
        @click="selectedId = s.id"
        :style="{
          textAlign: 'left',
          padding: '0.85rem 0.9rem',
          borderRadius: '13px',
          cursor: 'pointer',
          border: selectedId === s.id ? '1px solid var(--vp-c-brand-1)' : '1px solid var(--sv-card-border)',
          background: selectedId === s.id ? 'var(--vp-c-brand-soft)' : 'var(--sv-card-bg)',
          color: 'var(--vp-c-text-1)',
        }"
      >
        <div
          style="
            font-family: var(--vp-font-family-mono);
            font-size: 0.72rem;
            color: var(--vp-c-brand-1);
            margin-bottom: 0.25rem;
          "
        >
          LAYER {{ s.step }}
        </div>
        <div style="font-weight: 700; font-size: 0.9rem; line-height: 1.35;">{{ s.name }}</div>
      </button>
    </div>

    <div
      style="
        border-radius: 16px;
        border: 1px solid var(--sv-card-border);
        background: var(--sv-card-bg);
        padding: 1.35rem 1.45rem;
      "
    >
      <div style="display: flex; flex-wrap: wrap; align-items: center; gap: 0.6rem; margin-bottom: 0.6rem;">
        <span class="sv-pill">LAYER {{ activeStage.step }}</span>
        <strong style="font-size: 1.12rem;">{{ activeStage.name }}</strong>
        <span class="sv-pill sv-pill--emerald">{{ activeStage.tag }}</span>
      </div>
      <p style="margin: 0 0 0.85rem; color: var(--sv-text-muted); line-height: 1.65;">
        {{ activeStage.summary }}
      </p>
      <ul style="margin: 0; padding-left: 1.2rem; line-height: 1.7; font-size: 0.92rem;">
        <li v-for="(line, i) in activeStage.details" :key="i">{{ line }}</li>
      </ul>
    </div>
  </section>
</template>
