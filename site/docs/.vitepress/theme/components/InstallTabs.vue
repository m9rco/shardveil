<script setup lang="ts">
import { computed, ref } from "vue";

type TabId = "unix" | "windows" | "musl" | "completions";

const active = ref<TabId>("unix");
const copied = ref(false);

const tabs: { id: TabId; label: string; note: string; cmd: string }[] = [
  {
    id: "unix",
    label: "macOS / Linux 一键安装",
    note: "自动识别 Apple Silicon / Intel / x86_64 / ARM64，校验 SHA256SUMS，同时安装 shardveil + shardveil-s3 并默认写入 bash/zsh/fish 补全。",
    cmd: "curl -fsSL https://github.com/m9rco/shardveil/releases/latest/download/install.sh | sh",
  },
  {
    id: "windows",
    label: "Windows PowerShell",
    note: "自动识别 x86_64 / ARM64 MSVC，加入用户 PATH，默认安装并向 PowerShell $PROFILE 幂等注册双命令自动补全。",
    cmd: "irm https://github.com/m9rco/shardveil/releases/latest/download/install.ps1 | iex",
  },
  {
    id: "musl",
    label: "Linux 静态 musl",
    note: "零 glibc 依赖静态链接版本，适用于 Alpine Linux、OpenWrt、极简容器或低版本发行版。",
    cmd: "curl -fsSL https://github.com/m9rco/shardveil/releases/latest/download/install.sh | sh -s -- --libc musl",
  },
  {
    id: "completions",
    label: "手动导出 Completion",
    note: "两个二进制均内置 completions 子命令，支持 bash / zsh / fish / powershell / elvish。",
    cmd: "shardveil completions zsh --out ~/.zfunc/_shardveil && shardveil-s3 completions zsh --out ~/.zfunc/_shardveil-s3",
  },
];

const current = computed(() => tabs.find((t) => t.id === active.value) ?? tabs[0]);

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
    <h2 class="sv-section-title">一键安装（含默认 Shell 自动补全）</h2>
    <p class="sv-section-sub">
      全平台 8 目标 CI 预编译发行包（macOS ARM64/Intel · Linux x64/ARM64 glibc &amp; musl · Windows x64/ARM64），单条命令到位。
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
            {{ copied ? "已复制 ✓" : "复制" }}
          </button>
        </div>
        <p style="margin: 0.75rem 0 0; font-size: 0.85rem; color: var(--sv-text-muted);">
          {{ current.note }}
        </p>
      </div>
    </div>
  </section>
</template>
