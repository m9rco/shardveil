<script setup lang="ts">
import { computed, ref } from "vue";
import { useData } from "vitepress";

type TabId = "unix" | "windows" | "musl" | "selfhosted";

const { lang } = useData();
const isEn = computed(() => lang.value.startsWith("en"));

const active = ref<TabId>("unix");
const copied = ref(false);

const tabs = computed<{ id: TabId; label: string; note: string; cmd: string }[]>(() =>
  isEn.value
    ? [
        {
          id: "unix",
          label: "macOS / Linux One-Line",
          note: "Installs shardveil client by default (direct multi-cloud S3/R2/OSS/COS/B2), verifies SHA256SUMS, and configures bash/zsh/fish completions automatically.",
          cmd: "curl -fsSL https://github.com/m9rco/shardveil/releases/latest/download/install.sh | sh",
        },
        {
          id: "windows",
          label: "Windows PowerShell",
          note: "Auto-detects x86_64 / ARM64 MSVC, installs shardveil.exe into user PATH, and registers PowerShell completions in $PROFILE.",
          cmd: "irm https://github.com/m9rco/shardveil/releases/latest/download/install.ps1 | iex",
        },
        {
          id: "musl",
          label: "Linux Static musl",
          note: "Zero-glibc statically linked archive ideal for Alpine Linux, OpenWrt, minimal containers, or older distros.",
          cmd: "curl -fsSL https://github.com/m9rco/shardveil/releases/latest/download/install.sh | sh -s -- --libc musl",
        },
        {
          id: "selfhosted",
          label: "Optional Self-Hosted S3",
          note: "Optional add-on: installs both shardveil and the self-hosted zero-knowledge S3 server shardveil-s3 (Windows: -Role both).",
          cmd: "curl -fsSL https://github.com/m9rco/shardveil/releases/latest/download/install.sh | sh -s -- --role both",
        },
      ]
    : [
        {
          id: "unix",
          label: "macOS / Linux 一键安装",
          note: "默认仅安装 shardveil 客户端（直连多云 S3/R2/OSS/COS/B2），自动校验 SHA256SUMS 并默认写入 bash/zsh/fish 自动补全。",
          cmd: "curl -fsSL https://github.com/m9rco/shardveil/releases/latest/download/install.sh | sh",
        },
        {
          id: "windows",
          label: "Windows PowerShell",
          note: "自动识别 x86_64 / ARM64 MSVC，默认安装 shardveil.exe，加入用户 PATH 并在 PowerShell $PROFILE 中幂等注册补全。",
          cmd: "irm https://github.com/m9rco/shardveil/releases/latest/download/install.ps1 | iex",
        },
        {
          id: "musl",
          label: "Linux 静态 musl",
          note: "零 glibc 依赖静态链接包，适用于 Alpine Linux、OpenWrt、极简容器或低版本发行版。",
          cmd: "curl -fsSL https://github.com/m9rco/shardveil/releases/latest/download/install.sh | sh -s -- --libc musl",
        },
        {
          id: "selfhosted",
          label: "附加安装自建 S3 服务端",
          note: "可选附加功能：同时安装 shardveil 与零知识自建 S3 协议服务端 shardveil-s3（Windows 传 -Role both）。",
          cmd: "curl -fsSL https://github.com/m9rco/shardveil/releases/latest/download/install.sh | sh -s -- --role both",
        },
      ]
);

const current = computed(() => tabs.value.find((t) => t.id === active.value) ?? tabs.value[0]);

async function copyCmd() {
  try {
    await navigator.clipboard.writeText(current.value.cmd);
    copied.value = true;
    setTimeout(() => (copied.value = false), 1600);
  } catch {
    copied.value = false;
  }
}
</script>

<template>
  <section class="sv-section">
    <h2 class="sv-section-title">
      {{ isEn ? "One-Line Install (Client-First · Default Shell Completions)" : "一键安装（默认免自建 · 自动写入 Shell 补全）" }}
    </h2>
    <p class="sv-section-sub">
      {{
        isEn
          ? "Prebuilt across 8 CLI targets + native iOS 17+ IPA & Universal macOS 14+ App — ready for multi-cloud S3 out of the box."
          : "8 个桌面/服务器目标平台 + 原生 iOS 17+ IPA & 通用 macOS 14+ App 全自动 CI 预编译，开箱直连多云 S3。"
      }}
    </p>

    <div
      style="
        border-radius: 16px;
        border: 1px solid var(--sv-card-border);
        background: var(--sv-card-bg);
        overflow: hidden;
      "
    >
      <div
        style="
          display: flex;
          flex-wrap: wrap;
          gap: 0.4rem;
          padding: 0.75rem 1rem;
          border-bottom: 1px solid var(--sv-card-border);
        "
      >
        <button
          v-for="tab in tabs"
          :key="tab.id"
          type="button"
          @click="active = tab.id"
          :style="{
            padding: '0.38rem 0.78rem',
            borderRadius: '9px',
            fontSize: '0.84rem',
            fontWeight: 600,
            cursor: 'pointer',
            border: active === tab.id ? '1px solid var(--vp-c-brand-1)' : '1px solid transparent',
            background: active === tab.id ? 'var(--vp-c-brand-soft)' : 'transparent',
            color: active === tab.id ? 'var(--vp-c-brand-1)' : 'var(--sv-text-muted)',
          }"
        >
          {{ tab.label }}
        </button>
      </div>

      <div style="padding: 1.1rem 1.25rem;">
        <div
          style="
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 0.85rem;
            border-radius: 12px;
            background: var(--sv-code-bg);
            padding: 0.9rem 1rem;
            overflow-x: auto;
          "
        >
          <code
            style="
              color: #e2e8f0;
              font-family: var(--vp-font-family-mono);
              font-size: 0.86rem;
              white-space: nowrap;
            "
            >{{ current.cmd }}</code
          >
          <button
            type="button"
            @click="copyCmd"
            style="
              flex-shrink: 0;
              padding: 0.34rem 0.72rem;
              border-radius: 8px;
              border: 1px solid rgba(34, 211, 238, 0.38);
              background: rgba(6, 182, 212, 0.14);
              color: #22d3ee;
              font-size: 0.78rem;
              font-weight: 600;
              cursor: pointer;
            "
          >
            {{ copied ? (isEn ? "Copied ✓" : "已复制 ✓") : (isEn ? "Copy" : "复制") }}
          </button>
        </div>
        <p style="margin: 0.75rem 0 0; font-size: 0.85rem; color: var(--sv-text-muted);">
          {{ current.note }}
        </p>
      </div>
    </div>
  </section>
</template>
