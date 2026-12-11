<script setup lang="ts">
import { ref } from "vue";
import { withBase } from "vitepress";

const mode = ref<"stealth" | "tricloud">("tricloud");
</script>

<template>
  <section class="sv-hero">
    <div class="sv-hero-grid">
      <div>
        <div class="sv-badge-row">
          <span class="sv-pill">U5SV1 DOUBLE-AEAD</span>
          <span class="sv-pill sv-pill--emerald">AONT + REED-SOLOMON</span>
          <span class="sv-pill sv-pill--amber">5-MAGIC .IDEX CAS</span>
        </div>
        <h1 class="sv-hero-title">ShardVeil</h1>
        <p class="sv-hero-lead">
          基于 Rust 的零知识端到端 S3 隐蔽加密通信协议、自建 S3 协议中继服务端与 TCP-over-S3 隧道。
          以 <strong>U5SV1 双层 AEAD + AONT + 混合组装字典 + 条带交错 + 8 真 4 诱饵</strong>
          将密文横向分散至多云 S3 桶，兼顾隐蔽性、抗截获安全性、单云容灾与传输性能。
        </p>
        <div class="sv-cta-row">
          <a class="sv-btn sv-btn--primary" :href="withBase('/guide/quickstart')">快速上手 &amp; 一键安装</a>
          <a class="sv-btn sv-btn--ghost" :href="withBase('/guide/protocol')">阅读协议规范 v1</a>
          <a class="sv-btn sv-btn--ghost" :href="withBase('/guide/reed-solomon-multibucket')">多云 RS 容灾</a>
        </div>
      </div>

      <div class="sv-matrix-panel">
        <div class="sv-matrix-header">
          <span>LIVE EPOCH LAYOUT</span>
          <div style="display:flex;gap:0.4rem;">
            <button
              type="button"
              @click="mode = 'stealth'"
              :style="{
                padding: '0.18rem 0.5rem',
                borderRadius: '6px',
                border: mode === 'stealth' ? '1px solid #22d3ee' : '1px solid #334155',
                background: mode === 'stealth' ? 'rgba(34,211,238,0.16)' : 'transparent',
                color: '#e2e8f0',
                cursor: 'pointer',
                fontSize: '0.7rem',
              }"
            >
              单桶 8+4
            </button>
            <button
              type="button"
              @click="mode = 'tricloud'"
              :style="{
                padding: '0.18rem 0.5rem',
                borderRadius: '6px',
                border: mode === 'tricloud' ? '1px solid #34d399' : '1px solid #334155',
                background: mode === 'tricloud' ? 'rgba(52,211,153,0.16)' : 'transparent',
                color: '#e2e8f0',
                cursor: 'pointer',
                fontSize: '0.7rem',
              }"
            >
              三云 RS 8+4+4
            </button>
          </div>
        </div>

        <div v-if="mode === 'stealth'" class="sv-cloud-row">
          <div class="sv-cloud-box">
            <div class="sv-cloud-label">
              <span>S3 Bucket: telemetry-prod</span>
              <span>N-1 = 12 等长分片 + .idex</span>
            </div>
            <div class="sv-shard-chips">
              <span class="sv-chip sv-chip--real">R0</span>
              <span class="sv-chip sv-chip--decoy">D0</span>
              <span class="sv-chip sv-chip--real">R1</span>
              <span class="sv-chip sv-chip--real">R2</span>
              <span class="sv-chip sv-chip--decoy">D1</span>
              <span class="sv-chip sv-chip--real">R3</span>
              <span class="sv-chip sv-chip--real">R4</span>
              <span class="sv-chip sv-chip--real">R5</span>
              <span class="sv-chip sv-chip--decoy">D2</span>
              <span class="sv-chip sv-chip--real">R6</span>
              <span class="sv-chip sv-chip--decoy">D3</span>
              <span class="sv-chip sv-chip--real">R7</span>
              <span class="sv-chip sv-chip--idex">.idex [SV5MP]</span>
            </div>
          </div>
          <div style="color:#94a3b8;font-size:0.72rem;line-height:1.5;">
            • 缺失任意 1 个真分片 → AONT 零比特恢复<br />
            • 接收端默认全量诱饵掩护读 + 校验诱饵完整性
          </div>
        </div>

        <div v-else class="sv-cloud-row">
          <div class="sv-cloud-box">
            <div class="sv-cloud-label">
              <span>Cloud 1 · AWS S3 (Primary)</span>
              <span>4 coded + 2 decoy</span>
            </div>
            <div class="sv-shard-chips">
              <span class="sv-chip sv-chip--real">R0</span>
              <span class="sv-chip sv-chip--real">R3</span>
              <span class="sv-chip sv-chip--rs">P1</span>
              <span class="sv-chip sv-chip--real">R6</span>
              <span class="sv-chip sv-chip--decoy">D0</span>
              <span class="sv-chip sv-chip--decoy">D3</span>
              <span class="sv-chip sv-chip--idex">.idex</span>
            </div>
          </div>
          <div class="sv-cloud-box">
            <div class="sv-cloud-label">
              <span>Cloud 2 · Cloudflare R2 (Mirror)</span>
              <span>4 coded + 1 decoy</span>
            </div>
            <div class="sv-shard-chips">
              <span class="sv-chip sv-chip--real">R1</span>
              <span class="sv-chip sv-chip--rs">P0</span>
              <span class="sv-chip sv-chip--real">R4</span>
              <span class="sv-chip sv-chip--rs">P3</span>
              <span class="sv-chip sv-chip--decoy">D1</span>
              <span class="sv-chip sv-chip--idex">.idex</span>
            </div>
          </div>
          <div class="sv-cloud-box">
            <div class="sv-cloud-label">
              <span>Cloud 3 · shardveil-s3 / MinIO</span>
              <span>4 coded + 1 decoy</span>
            </div>
            <div class="sv-shard-chips">
              <span class="sv-chip sv-chip--real">R2</span>
              <span class="sv-chip sv-chip--real">R5</span>
              <span class="sv-chip sv-chip--rs">P2</span>
              <span class="sv-chip sv-chip--real">R7</span>
              <span class="sv-chip sv-chip--decoy">D2</span>
              <span class="sv-chip sv-chip--idex">.idex</span>
            </div>
          </div>
          <div style="color:#94a3b8;font-size:0.72rem;line-height:1.5;">
            • 单云仅见 4 编码片 &lt; K=8 → 零单云泄露<br />
            • 任一整云宕机 → 镜像 .idex + RS 无损自愈
          </div>
        </div>
      </div>
    </div>
  </section>
</template>
