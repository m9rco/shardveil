<script setup lang="ts">
import { computed } from "vue";
import { useData, withBase } from "vitepress";
import HomeHero from "./HomeHero.vue";
import InstallTabs from "./InstallTabs.vue";
import ProtocolPipeline from "./ProtocolPipeline.vue";

const { lang } = useData();
const isEn = computed(() => lang.value.startsWith("en"));

const guides = computed(() =>
  isEn.value
    ? [
        {
          href: "/en/guide/quickstart",
          icon: "⚡",
          badge: "DEFAULT",
          title: "Quick Start & Multi-Cloud",
          desc: "One-line install with default shell completions, Cloudflare R2 + AWS S3 + OSS pairing, encrypted drops, proxy & SSH tunnel.",
        },
        {
          href: "/en/guide/traffic-proxy",
          icon: "🧭",
          badge: "PROXY",
          title: "Covert Traffic Proxy",
          desc: "Unified mixed SOCKS5 + HTTP/HTTPS CONNECT proxy over S3 with remote DNS anti-leak, 20ms frame coalescing, auth & SSRF guard.",
        },
        {
          href: "/en/guide/modes-and-rate-control",
          icon: "🎛️",
          badge: "TRADE-OFF",
          title: "Modes, AIMD & Cost Guard",
          desc: "ghost / balanced / resilient / turbo security-vs-performance presets, per-cloud AIMD anti-throttling & 60s byte budgets.",
        },
        {
          href: "/en/guide/apple-companion",
          icon: "📱",
          badge: "iOS & macOS",
          title: "Native Apple Companion",
          desc: "Zero-FFI pure Swift + Apple CryptoKit app with byte-for-byte Rust parity, Keychain storage, and cloud-first P2P pairing.",
        },
        {
          href: "/en/guide/reed-solomon-multibucket",
          icon: "🌐",
          badge: "HA + RS",
          title: "Reed-Solomon & Multi-Bucket",
          desc: "GF(2⁸) erasure redundancy, KeyedSpread role-balanced cloud routing, .idex mirroring & lossless single-cloud outage recovery.",
        },
        {
          href: "/en/guide/protocol",
          icon: "🔐",
          badge: "SPEC v1",
          title: "Wire & Crypto Spec (v1)",
          desc: "Byte-level U5SV1 double AEAD, AONT, 16-page bijective codebook, 8+4 shards, 5-magic .idex & multiplexed proxy framing.",
        },
        {
          href: "/en/guide/architecture",
          icon: "🛡️",
          badge: "SECURITY",
          title: "Architecture & Threat Model",
          desc: "Zero-knowledge multi-cloud relay, MITM partial-capture, rollback, traffic-analysis, and DNS-leak security proofs.",
        },
        {
          href: "/en/guide/cli-reference",
          icon: "⌨️",
          badge: "CLI",
          title: "CLI Reference & Completions",
          desc: "All shardveil commands, proxy & tunnel flags, config directories, and Bash/Zsh/Fish/PowerShell auto-completions.",
        },
        {
          href: "/en/guide/s3-server",
          icon: "🗄️",
          badge: "ADD-ON",
          title: "Optional Self-Hosted S3",
          desc: "Optional zero-knowledge shardveil-s3 server with full S3 REST API, SigV4, CAS, Multipart, ephemeral RAM store & TTL reaper.",
        },
      ]
    : [
        {
          href: "/guide/quickstart",
          icon: "⚡",
          badge: "DEFAULT",
          title: "快速开始与多云实战",
          desc: "一键安装（默认免自建 + 自动写入 Shell Completion）、Cloudflare R2 + AWS S3 + OSS 三云配对、代理与隧道上手。",
        },
        {
          href: "/guide/traffic-proxy",
          icon: "🧭",
          badge: "PROXY",
          title: "隐蔽流量代理（SOCKS5/HTTP）",
          desc: "单端口混合 SOCKS5h + HTTP/HTTPS CONNECT 代理、远端 DNS 防泄露、20ms 多流合并、鉴权与 SSRF 出口策略。",
        },
        {
          href: "/guide/modes-and-rate-control",
          icon: "🎛️",
          badge: "TRADE-OFF",
          title: "模式选择与动态速率/成本",
          desc: "ghost / balanced / resilient / turbo 四档安全与性能取舍、每云独立 AIMD 自适应防限流与 60s 流量费用护栏。",
        },
        {
          href: "/guide/apple-companion",
          icon: "📱",
          badge: "iOS & macOS",
          title: "iOS / macOS 原生伴侣端",
          desc: "零 FFI 纯 Swift + Apple CryptoKit 与 Rust 字节级互通，Keychain 身份存储，手机/Mac 直接点对点接入多云 S3。",
        },
        {
          href: "/guide/reed-solomon-multibucket",
          icon: "🌐",
          badge: "HA + RS",
          title: "Reed-Solomon 与多桶路由",
          desc: "GF(2⁸) 可选纠删码冗余、KeyedSpread 角色均衡跨云路由、.idex 跨云镜像与整云宕机无损自愈证明。",
        },
        {
          href: "/guide/protocol",
          icon: "🔐",
          badge: "SPEC v1",
          title: "字节级协议规范 (v1)",
          desc: "U5SV1 双层 AEAD、AONT、内置 16 页双射字典、8真4诱饵、五魔术头 .idex 与多路复用代理帧定义。",
        },
        {
          href: "/guide/architecture",
          icon: "🛡️",
          badge: "SECURITY",
          title: "系统架构与威胁模型",
          desc: "零知识多云提供商、中间人部分截获、主动篡改回滚、流量时序侧信道与 DNS 泄露防护模型。",
        },
        {
          href: "/guide/cli-reference",
          icon: "⌨️",
          badge: "CLI",
          title: "CLI 参考与 Shell 补全",
          desc: "shardveil 与 shardveil-s3 全命令参数、流量代理与隧道选项、配置目录与 5 种 Shell 自动补全说明。",
        },
        {
          href: "/guide/s3-server",
          icon: "🗄️",
          badge: "ADD-ON",
          title: "可选自建 shardveil-s3",
          desc: "附加私有化零知识 S3 协议服务端：完整 S3 REST API、AWS SigV4、CAS、Multipart、纯内存无痕与 TTL 清理。",
        },
      ]
);
</script>

<template>
  <div class="sv-page-wrap">
    <HomeHero />
    <InstallTabs />
    <ProtocolPipeline />

    <section class="sv-section">
      <div class="sv-section-head">
        <h2 class="sv-section-title">{{ isEn ? "Documentation" : "文档导航" }}</h2>
        <p class="sv-section-sub">
          <template v-if="!isEn">
            中英文双语技术规范、隐蔽流量代理、模式权衡、Apple 伴侣端与可选自建指南均由仓库
            <code>docs/</code> 自动同步构建。
          </template>
          <template v-else>
            All bilingual technical specs, covert traffic proxy guides, mode trade-offs, Apple companion docs, and optional self-hosting guides are synced automatically from
            <code>docs/</code>.
          </template>
        </p>
      </div>

      <div class="sv-cards">
        <a
          v-for="item in guides"
          :key="item.href"
          class="sv-card"
          :href="withBase(item.href)"
        >
          <div class="sv-card-top">
            <span class="sv-card-icon">{{ item.icon }}</span>
            <span class="sv-card-tag">{{ item.badge }}</span>
          </div>
          <h3 class="sv-card-title">{{ item.title }}</h3>
          <p class="sv-card-desc">{{ item.desc }}</p>
        </a>
      </div>
    </section>
  </div>
</template>
