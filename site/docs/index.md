---
layout: page
title: ShardVeil — 零知识端到端 S3 隐蔽加密通信协议
description: U5SV1 双层 AEAD、AONT、混合字典、条带交错、8真4诱饵、Reed-Solomon 多云多桶横向路由与五魔术头 .idex 原子指针。
---

<div class="sv-page-wrap">
  <HomeHero />
  <InstallTabs />
  <ProtocolPipeline />

  <section class="sv-section">
    <h2 class="sv-section-title">文档导航</h2>
    <p class="sv-section-sub">全部技术规范、部署指南与安全证明直接由仓库 <code>docs/</code> 自动同步生成。</p>

    <div class="sv-cards">
      <a class="sv-card" href="./guide/quickstart">
        <h3>⚡ 快速开始与一键安装</h3>
        <p>三分钟完成跨平台安装（默认写入 Shell Completion）、身份配对、密信/文件投递与 TCP-over-S3 隧道。</p>
      </a>
      <a class="sv-card" href="./guide/protocol">
        <h3>🔐 字节级协议规范 (v1)</h3>
        <p>U5SV1 双层 AEAD、AONT 全有或全无变换、内置字典 S-Box、条带交错与五魔术头 .idex 完整线缆定义。</p>
      </a>
      <a class="sv-card" href="./guide/reed-solomon-multibucket">
        <h3>🌐 Reed-Solomon 与多云路由</h3>
        <p>GF(2^8) 可选纠删码冗余、KeyedSpread 跨云分片路由、.idex 镜像容灾与整云宕机无损自愈。</p>
      </a>
      <a class="sv-card" href="./guide/s3-server">
        <h3>🗄️ shardveil-s3 协议服务端</h3>
        <p>完整 S3 REST API 清单、AWS SigV4 鉴权、条件 CAS 原子写、Multipart、TTL 清理与 Nginx/Systemd/Docker 部署。</p>
      </a>
      <a class="sv-card" href="./guide/architecture">
        <h3>🛡️ 系统架构与威胁模型</h3>
        <p>针对诚实但好奇 S3 提供商、中间人部分截获、主动篡改回滚与流量时序分析的纵深防御分析。</p>
      </a>
      <a class="sv-card" href="./guide/cli-reference">
        <h3>⌨️ CLI 参考与 Completion</h3>
        <p>shardveil 与 shardveil-s3 全部子命令、多平台配置路径、环境变量与 5 种 Shell 自动补全说明。</p>
      </a>
    </div>
  </section>
</div>
