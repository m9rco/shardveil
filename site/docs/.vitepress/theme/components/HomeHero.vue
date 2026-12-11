<script setup lang="ts">
import { ref } from "vue";
import { withBase } from "vitepress";

const mode = ref<"stealth" | "tricloud">("tricloud");
</script>

<template>
  <section class="sv-hero">
    <div class="sv-hero-grid">
      <div>
        <div style="display:flex;align-items:center;gap:0.9rem;margin-bottom:1.1rem;">
          <img
            :src="withBase('/logo.svg')"
            alt="ShardVeil Emblem"
            width="62"
            height="62"
            style="flex-shrink:0;filter:drop-shadow(0 6px 18px rgba(6,182,212,0.28));"
          />
          <div>
            <h1 class="sv-hero-title" style="margin:0;">ShardVeil</h1>
            <div style="font-family:var(--vp-font-family-mono);font-size:0.76rem;color:var(--sv-text-muted);margin-top:0.15rem;">
              MULTI-CLOUD ZERO-KNOWLEDGE COVERT S3 PROTOCOL
            </div>
          </div>
        </div>

        <div class="sv-badge-row">
          <span class="sv-pill">U5SV1 DOUBLE-AEAD</span>
          <span class="sv-pill sv-pill--emerald">MULTI-CLOUD P2P + RS</span>
          <span class="sv-pill sv-pill--amber">iOS 17+ &amp; macOS 14+</span>
        </div>

        <p class="sv-hero-lead">
          <strong>默认公有云点对点中继，免自建服务器</strong>——直接复用 Cloudflare R2、AWS S3、阿里云 OSS、腾讯云 COS、Backblaze B2
          等云厂商桶横向分散 <strong>8 真 4 诱饵（+ 可选 RS 纠删）</strong>分片。内置四档安全/性能模式（<code>ghost</code> / <code>balanced</code> / <code>resilient</code> / <code>turbo</code>）、动态 AIMD 速率与费用护栏、原生 <strong>iOS / macOS Swift 伴侣端</strong>，自建 <code>shardveil-s3</code> 仅作可选附加功能。
        </p>

        <div class="sv-cta-row">
          <a class="sv-btn sv-btn--primary" :href="withBase('/guide/quickstart')">快速上手 &amp; 一键安装</a>
          <a class="sv-btn sv-btn--ghost" :href="withBase('/guide/apple-companion')">iOS / macOS 伴侣端</a>
          <a class="sv-btn sv-btn--ghost" :href="withBase('/guide/modes-and-rate-control')">模式与动态限速</a>
        </div>
      </div>

      <div class="sv-matrix-panel">
        <div class="sv-matrix-header">
          <span>LIVE EPOCH LAYOUT</span>
          <div style="display:flex;gap:0.4rem;">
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
              多云 Resilient 8+4+4
            </button>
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
              单桶 Balanced 8+4
            </button>
          </div>
        </div>

        <div v-if="mode === 'tricloud'" class="sv-cloud-row">
          <div class="sv-cloud-box">
            <div class="sv-cloud-label">
              <span>Cloud 1 · Cloudflare R2 (Zero Egress)</span>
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
              <span>Cloud 2 · Amazon S3 (Mirror)</span>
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
              <span>Cloud 3 · Aliyun OSS / Backblaze B2</span>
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
            • 每云独立 AIMD 速率与 60s 字节预算，防限流防天价账单<br />
            • 单云仅见 4 片 &lt; K=8 零泄露；整云宕机 RS + 镜像 .idex 无损自愈
          </div>
        </div>

        <div v-else class="sv-cloud-row">
          <div class="sv-cloud-box">
            <div class="sv-cloud-label">
              <span>S3 Bucket: edge-r2</span>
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
            • 支持 <code>ghost</code> / <code>balanced</code> / <code>turbo</code> 一键切换安全与成本取舍
          </div>
        </div>
      </div>
    </div>
  </section>
</template>
