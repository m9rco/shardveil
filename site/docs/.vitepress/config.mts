import { defineConfig } from "vitepress";
import { defineTeekConfig } from "vitepress-theme-teek/config";
import { enNav, zhNav } from "./generated/nav.mts";
import { enSidebar, zhSidebar } from "./generated/sidebar.mts";

const teekConfig = defineTeekConfig({
  themeEnhance: { enabled: false },
  articleAnalyze: { showInfo: false },
  articleUpdate: { enabled: false },
  breadcrumb: { enabled: false },
  vitePlugins: { sidebar: false, fileContentLoaderIgnore: ["**/*.md"] },
});

export default defineConfig({
  title: "ShardVeil",
  appearance: "dark",
  base: "/shardveil/",
  lastUpdated: true,
  cleanUrls: true,
  head: [
    ["link", { rel: "icon", type: "image/svg+xml", href: "/shardveil/favicon.svg" }],
    ["meta", { name: "theme-color", content: "#070b12" }],
  ],
  extends: teekConfig,
  markdown: {
    config(md) {
      const defaultFence = md.renderer.rules.fence!;
      md.renderer.rules.fence = (tokens, index, options, env, renderer) => {
        const token = tokens[index];
        const info = token.info.trim().split(/\s+/, 1)[0].toLowerCase();
        if (info === "mermaid") {
          const source = md.utils.escapeHtml(token.content).replaceAll("\n", "&#10;");
          return `<MermaidDiagram source="${source}" />\n`;
        }
        return defaultFence(tokens, index, options, env, renderer);
      };
    },
  },
  locales: {
    root: {
      label: "简体中文",
      lang: "zh-CN",
      description:
        "面向多云 S3 的零知识端到端隐蔽加密通信、混合 SOCKS5/HTTP 流量代理与 SSH 隧道协议。",
      themeConfig: {
        nav: zhNav,
        sidebar: zhSidebar,
        outline: { level: [2, 3], label: "本页目录" },
        docFooter: { prev: "上一篇", next: "下一篇" },
        sidebarMenuLabel: "文档目录",
        returnToTopLabel: "返回顶部",
        langMenuLabel: "切换语言",
        lastUpdated: { text: "最近更新" },
      },
    },
    en: {
      label: "English",
      lang: "en-US",
      link: "/en/",
      description:
        "Zero-knowledge end-to-end covert communication, mixed SOCKS5 + HTTP/HTTPS traffic proxy, and SSH tunnel over multi-cloud S3.",
      themeConfig: {
        nav: enNav,
        sidebar: enSidebar,
        outline: { level: [2, 3], label: "On this page" },
        docFooter: { prev: "Previous", next: "Next" },
        sidebarMenuLabel: "Menu",
        returnToTopLabel: "Back to top",
        langMenuLabel: "Change language",
        lastUpdated: { text: "Last updated" },
      },
    },
  },
  themeConfig: {
    logo: "/logo.svg",
    siteTitle: "ShardVeil",
    socialLinks: [{ icon: "github", link: "https://github.com/m9rco/shardveil" }],
    search: {
      provider: "local",
    },
    footer: {
      message: "Released under the MIT License · Built with VitePress + Teek",
      copyright: "Copyright © 2026 Marco (m9rco/shardveil)",
    },
  },
});
