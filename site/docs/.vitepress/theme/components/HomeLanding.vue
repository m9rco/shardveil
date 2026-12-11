<script setup lang="ts">
import { withBase } from "vitepress";
import HomeHero from "./HomeHero.vue";
import InstallTabs from "./InstallTabs.vue";
import ProtocolPipeline from "./ProtocolPipeline.vue";

const guides = [
  {
    href: "/guide/quickstart",
    icon: "⚡",
    badge: "DEFAULT",
    title: "快速开始与多云实战",
    desc: "一键安装（默认免自建 + 自动写入 Shell Completion）、Cloudflare R2 + AWS S3 + OSS 三云配对、加密收发与 TCP 隧道。",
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
    desc: "U5SV1 双层 AEAD、AONT 全有或全无变换、内置 16 页双射字典、条带交错与五魔术头 .idex 线缆定义。",
  },
  {
    href: "/guide/architecture",
    icon: "🛡️",
    badge: "SECURITY",
    title: "系统架构与威胁模型",
    desc: "零知识多云提供商、中间人部分截获、主动篡改回滚与流量时序侧信道的纵深安全模型。",
  },
  {
    href: "/guide/cli-reference",
    icon: "⌨️",
    badge: "CLI",
    title: "CLI 参考与 Shell 补全",
    desc: "shardveil 与 shardveil-s3 全命令参数、多平台配置目录、环境变量与 5 种 Shell 自动补全说明。",
  },
  {
    href: "/guide/s3-server",
    icon: "🗄️",
    badge: "ADD-ON",
    title: "可选自建 shardveil-s3",
    desc: "附加私有化零知识 S3 协议服务端：完整 S3 REST API、AWS SigV4、CAS、Multipart、纯内存无痕与 TTL 清理。",
  },
];
</script>

<template>
  <div class="sv-page-wrap">
    <HomeHero />
    <InstallTabs />
    <ProtocolPipeline />

    <section class="sv-section">
      <div class="sv-section-head">
        <h2 class="sv-section-title">文档导航</h2>
        <p class="sv-section-sub">
          全部技术规范、模式权衡、多云配置、Apple 原生伴侣端与可选自建指南均由仓库
          <code>docs/</code> 自动同步构建。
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
