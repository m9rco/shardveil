import { defineConfig } from "vitepress";
import { defineTeekConfig } from "vitepress-theme-teek/config";
import { nav } from "./generated/nav.mts";
import { sidebar } from "./generated/sidebar.mts";

const teekConfig = defineTeekConfig({
  themeEnhance: { enabled: false },
  articleAnalyze: { showInfo: false },
  articleUpdate: { enabled: false },
  breadcrumb: { enabled: false },
  vitePlugins: { sidebar: false, fileContentLoaderIgnore: ["**/*.md"] },
});

export default defineConfig({
  title: "ShardVeil",
  description:
    "面向多云 S3 的零知识端到端隐蔽加密通信协议：U5SV1 双层 AEAD、AONT、混合字典、8真4诱饵、Reed-Solomon 多云容灾、动态 AIMD 速率控制与五魔术头 .idex 原子指针。",
  lang: "zh-CN",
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
  themeConfig: {
    logo: "/logo.svg",
    siteTitle: "ShardVeil",
    nav,
    sidebar,
    outline: { level: [2, 3], label: "本页目录" },
    docFooter: { prev: "上一篇", next: "下一篇" },
    sidebarMenuLabel: "文档目录",
    returnToTopLabel: "返回顶部",
    lastUpdated: { text: "最近更新" },
    socialLinks: [{ icon: "github", link: "https://github.com/m9rco/shardveil" }],
    search: {
      provider: "local",
      options: {
        translations: {
          button: { buttonText: "搜索文档", buttonAriaLabel: "搜索文档" },
          modal: {
            displayDetails: "显示详细列表",
            resetButtonTitle: "重置搜索",
            backButtonTitle: "关闭搜索",
            noResultsText: "未找到相关内容",
            footer: {
              selectText: "选择",
              navigateText: "切换",
              closeText: "关闭",
            },
          },
        },
      },
    },
    footer: {
      message: "Released under the MIT License · Built with VitePress + Teek",
      copyright: "Copyright © 2026 Marco (m9rco/shardveil)",
    },
  },
});
