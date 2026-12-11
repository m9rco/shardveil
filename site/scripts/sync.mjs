import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const siteRoot = path.resolve(__dirname, "..");
const repoRoot = path.resolve(siteRoot, "..");
const generatedDir = path.join(siteRoot, "docs", ".vitepress", "generated");
const publicDir = path.join(siteRoot, "docs", "public");

const LOCALE_SECTIONS = {
  zh: {
    outDir: path.join(siteRoot, "docs", "guide"),
    routePrefix: "/guide",
    sections: [
      {
        group: "快速入门与实战",
        items: [
          {
            src: "docs/QUICKSTART.md",
            slug: "quickstart",
            title: "快速开始与一键安装",
            description: "默认多云 S3 上手、一键安装、Shell 补全、流量代理与 SSH 隧道实战",
          },
          {
            src: "docs/TRAFFIC_PROXY.md",
            slug: "traffic-proxy",
            title: "隐蔽流量代理（SOCKS5 + HTTP/HTTPS）",
            description: "单端口混合 SOCKS5h + HTTP/HTTPS CONNECT 代理、远端 DNS 防泄露、帧合并与 SSRF 策略",
          },
          {
            src: "docs/MODES_AND_RATE_CONTROL.md",
            slug: "modes-and-rate-control",
            title: "模式选择与动态速率/成本控制",
            description: "ghost / balanced / resilient / turbo 安全与性能取舍、AIMD 防限流与 60s 流量护栏",
          },
          {
            src: "docs/APPLE_COMPANION.md",
            slug: "apple-companion",
            title: "iOS / macOS 原生伴侣端",
            description: "零 FFI 纯 Swift + Apple CryptoKit 原生客户端，与 Rust CLI 字节级互通，默认多云 P2P 中继",
          },
          {
            src: "docs/CLI_REFERENCE.md",
            slug: "cli-reference",
            title: "CLI 命令与 Shell 补全",
            description: "shardveil 与 shardveil-s3 全命令参数、代理与隧道、配置目录与自动补全",
          },
        ],
      },
      {
        group: "核心协议与密码学",
        items: [
          {
            src: "docs/ARCHITECTURE.md",
            slug: "architecture",
            title: "系统架构与威胁模型",
            description: "零知识多云 S3 架构、抗截获/抗回滚/抗流量分析/防 DNS 泄露威胁模型",
          },
          {
            src: "docs/PROTOCOL.md",
            slug: "protocol",
            title: "线缆与加密协议规范 (v1)",
            description: "U5SV1 双层 AEAD、AONT、混合字典、8真4诱饵、五魔术头 .idex 与代理多路复用帧规范",
          },
          {
            src: "docs/REED_SOLOMON_AND_MULTIBUCKET.md",
            slug: "reed-solomon-multibucket",
            title: "Reed-Solomon 与多云多桶路由",
            description: "GF(2^8) 可选纠删码冗余、KeyedSpread 角色均衡多云横向路由与整云宕机自愈",
          },
        ],
      },
      {
        group: "可选附加组件",
        items: [
          {
            src: "docs/S3_SERVER.md",
            slug: "s3-server",
            title: "可选自建 shardveil-s3 服务端",
            description: "完整 S3 REST API、AWS SigV4、CAS、Multipart、纯内存无痕与私有部署",
          },
        ],
      },
    ],
  },
  en: {
    outDir: path.join(siteRoot, "docs", "en", "guide"),
    routePrefix: "/en/guide",
    sections: [
      {
        group: "Getting Started",
        items: [
          {
            src: "docs/en/QUICKSTART.md",
            slug: "quickstart",
            title: "Quick Start & One-Line Install",
            description: "Multi-cloud S3 pairing by default, one-line install, shell completions, traffic proxy & SSH tunnel",
          },
          {
            src: "docs/en/TRAFFIC_PROXY.md",
            slug: "traffic-proxy",
            title: "Covert Traffic Proxy (SOCKS5 + HTTP/HTTPS)",
            description: "Unified mixed SOCKS5h + HTTP/HTTPS CONNECT proxy over S3, remote DNS, frame coalescing & SSRF policies",
          },
          {
            src: "docs/en/MODES_AND_RATE_CONTROL.md",
            slug: "modes-and-rate-control",
            title: "Modes, Dynamic AIMD & Cost Guard",
            description: "ghost / balanced / resilient / turbo security-vs-performance trade-offs, AIMD pacing & 60s byte budgets",
          },
          {
            src: "docs/en/APPLE_COMPANION.md",
            slug: "apple-companion",
            title: "iOS / macOS Native Companion",
            description: "Zero-FFI pure Swift + Apple CryptoKit app with byte-for-byte Rust parity and cloud-first P2P",
          },
          {
            src: "docs/en/CLI_REFERENCE.md",
            slug: "cli-reference",
            title: "CLI Reference & Shell Completions",
            description: "All shardveil commands, traffic proxy, SSH tunnel, config paths, and Bash/Zsh/Fish/PowerShell completions",
          },
        ],
      },
      {
        group: "Protocol & Cryptography",
        items: [
          {
            src: "docs/en/ARCHITECTURE.md",
            slug: "architecture",
            title: "Architecture & Threat Model",
            description: "Zero-knowledge multi-cloud S3 architecture, MITM partial-capture, rollback, and DNS-leak defenses",
          },
          {
            src: "docs/en/PROTOCOL.md",
            slug: "protocol",
            title: "Wire & Crypto Specification (v1)",
            description: "U5SV1 double AEAD, AONT, codebook, 8+4 shards, 5-magic .idex, and multiplexed proxy framing",
          },
          {
            src: "docs/en/REED_SOLOMON_AND_MULTIBUCKET.md",
            slug: "reed-solomon-multibucket",
            title: "Reed-Solomon & Multi-Cloud Routing",
            description: "GF(2^8) erasure coding, KeyedSpread role-balanced multi-bucket routing & cloud-outage failover",
          },
        ],
      },
      {
        group: "Optional Add-On",
        items: [
          {
            src: "docs/en/S3_SERVER.md",
            slug: "s3-server",
            title: "Optional Self-Hosted shardveil-s3",
            description: "Standards-compliant zero-knowledge S3 HTTP server, SigV4, CAS, Multipart & ephemeral RAM store",
          },
        ],
      },
    ],
  },
};

fs.mkdirSync(generatedDir, { recursive: true });
fs.mkdirSync(publicDir, { recursive: true });

const brandLogoSrc = path.join(repoRoot, "assets", "logo.svg");
if (fs.existsSync(brandLogoSrc)) {
  const logoSvg = fs.readFileSync(brandLogoSrc, "utf8");
  fs.writeFileSync(path.join(publicDir, "logo.svg"), logoSvg, "utf8");
  fs.writeFileSync(path.join(publicDir, "favicon.svg"), logoSvg, "utf8");
}
const brandLogoPngSrc = path.join(repoRoot, "assets", "logo.png");
if (fs.existsSync(brandLogoPngSrc)) {
  fs.copyFileSync(brandLogoPngSrc, path.join(publicDir, "logo.png"));
}

const manifestItems = [];

for (const [locale, cfg] of Object.entries(LOCALE_SECTIONS)) {
  fs.mkdirSync(cfg.outDir, { recursive: true });
  for (const existing of fs.readdirSync(cfg.outDir)) {
    if (existing.endsWith(".md")) {
      fs.unlinkSync(path.join(cfg.outDir, existing));
    }
  }

  const linkMap = new Map();
  for (const section of cfg.sections) {
    for (const item of section.items) {
      const basename = path.basename(item.src);
      linkMap.set(basename, `${cfg.routePrefix}/${item.slug}`);
      linkMap.set(`docs/${basename}`, `${cfg.routePrefix}/${item.slug}`);
      linkMap.set(`docs/en/${basename}`, `${cfg.routePrefix}/${item.slug}`);
    }
  }

  for (const section of cfg.sections) {
    for (const item of section.items) {
      const absSrc = path.join(repoRoot, item.src);
      if (!fs.existsSync(absSrc)) {
        throw new Error(`Missing source doc: ${item.src}`);
      }
      let body = fs.readFileSync(absSrc, "utf8");
      for (const [orig, target] of linkMap.entries()) {
        const escaped = orig.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        body = body.replace(new RegExp(`\\((?:\\.\\/)?${escaped}(#[^)]*)?\\)`, "g"), `(${target}$1)`);
      }

      const frontmatter = [
        "---",
        `title: ${JSON.stringify(item.title)}`,
        `description: ${JSON.stringify(item.description)}`,
        "---",
        "",
      ].join("\n");

      const outPath = path.join(cfg.outDir, `${item.slug}.md`);
      fs.writeFileSync(outPath, `${frontmatter}${body}`, "utf8");

      manifestItems.push({
        locale,
        group: section.group,
        slug: item.slug,
        route: `${cfg.routePrefix}/${item.slug}`,
        relMd: locale === "zh" ? `guide/${item.slug}.md` : `en/guide/${item.slug}.md`,
        relHtml: locale === "zh" ? `guide/${item.slug}.html` : `en/guide/${item.slug}.html`,
        title: item.title,
        source: item.src,
      });
    }
  }
}

const zhNav = [
  { text: "首页", link: "/" },
  { text: "快速开始", link: "/guide/quickstart" },
  { text: "流量代理", link: "/guide/traffic-proxy" },
  { text: "模式与限速", link: "/guide/modes-and-rate-control" },
  { text: "iOS / macOS", link: "/guide/apple-companion" },
  { text: "协议规范", link: "/guide/protocol" },
  { text: "Releases", link: "https://github.com/m9rco/shardveil/releases" },
];

const enNav = [
  { text: "Home", link: "/en/" },
  { text: "Quick Start", link: "/en/guide/quickstart" },
  { text: "Traffic Proxy", link: "/en/guide/traffic-proxy" },
  { text: "Modes & AIMD", link: "/en/guide/modes-and-rate-control" },
  { text: "iOS / macOS", link: "/en/guide/apple-companion" },
  { text: "Protocol", link: "/en/guide/protocol" },
  { text: "Releases", link: "https://github.com/m9rco/shardveil/releases" },
];

const zhSidebar = {
  "/guide/": LOCALE_SECTIONS.zh.sections.map((section) => ({
    text: section.group,
    collapsed: false,
    items: section.items.map((item) => ({
      text: item.title,
      link: `/guide/${item.slug}`,
    })),
  })),
};

const enSidebar = {
  "/en/guide/": LOCALE_SECTIONS.en.sections.map((section) => ({
    text: section.group,
    collapsed: false,
    items: section.items.map((item) => ({
      text: item.title,
      link: `/en/guide/${item.slug}`,
    })),
  })),
};

fs.writeFileSync(
  path.join(generatedDir, "nav.mts"),
  `// Auto-generated by site/scripts/sync.mjs — do not edit manually.\nexport const zhNav = ${JSON.stringify(zhNav, null, 2)};\nexport const enNav = ${JSON.stringify(enNav, null, 2)};\n`,
  "utf8"
);

fs.writeFileSync(
  path.join(generatedDir, "sidebar.mts"),
  `// Auto-generated by site/scripts/sync.mjs — do not edit manually.\nexport const zhSidebar = ${JSON.stringify(zhSidebar, null, 2)};\nexport const enSidebar = ${JSON.stringify(enSidebar, null, 2)};\n`,
  "utf8"
);

fs.writeFileSync(
  path.join(generatedDir, "manifest.json"),
  JSON.stringify(
    {
      generatedAt: new Date().toISOString(),
      pages: manifestItems,
    },
    null,
    2
  ) + "\n",
  "utf8"
);

console.log(`[sync] Synced ${manifestItems.length} bilingual docs (ZH + EN) + brand logo into site/docs/.`);
