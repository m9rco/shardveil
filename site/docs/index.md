---
layout: page
title: ShardVeil — 多云零知识端到端 S3 隐蔽加密通信协议
description: 默认免自建多云 S3 加密通信与隧道：U5SV1 双层 AEAD、AONT、混合字典、8真4诱饵、Reed-Solomon 容灾、动态 AIMD 限速与五魔术头 .idex。
---

<div class="sv-page-wrap">
  <HomeHero />
  <InstallTabs />
  <ProtocolPipeline />

  <section class="sv-section">
    <h2 class="sv-section-title">文档导航</h2>
    <p class="sv-section-sub">全部技术规范、模式权衡、多云配置与自建附加指南均由仓库 <code>docs/</code> 自动同步构建。</p>

    <div class="sv-cards">
      <a class="sv-card" href="./guide/quickstart">
        <h3>⚡ 快速开始与多云实战</h3>
        <p>一键安装（默认写入 Shell Completion）、Cloudflare R2 + AWS S3 + OSS 三云配对、文件投递与 TCP-over-S3 隧道。</p>
      </a>
      <a class="sv-card" href="./guide/modes-and-rate-control">
        <h3>🎛️ 模式选择与动态速率/成本</h3>
        <p>ghost / balanced / resilient / turbo 四档安全与性能取舍、每桶 AIMD 自适应防限流与 60s 流量费用护栏。</p>
      </a>
      <a class="sv-card" href="./guide/reed-solomon-multibucket">
        <h3>🌐 Reed-Solomon 与多桶路由</h3>
        <p>GF(2⁸) 可选纠删码冗余、KeyedSpread 角色均衡多云路由、.idex 跨云镜像与整云宕机无损自愈。</p>
      </a>
      <a class="sv-card" href="./guide/protocol">
        <h3>🔐 字节级协议规范 (v1)</h3>
        <p>U5SV1 双层 AEAD、AONT 全有或全无变换、内置 16 页双射字典、条带交错与五魔术头 .idex 线缆定义。</p>
      </a>
      <a class="sv-card" href="./guide/architecture">
        <h3>🛡️ 系统架构与威胁模型</h3>
        <p>零知识多云提供商、中间人部分截获、主动篡改回滚与流量时序侧信道的纵深安全模型。</p>
      </a>
      <a class="sv-card" href="./guide/s3-server">
        <h3>🗄️ 可选自建 shardveil-s3</h3>
        <p>附加私有化零知识 S3 协议服务端：完整 S3 REST API、AWS SigV4、CAS、Multipart、纯内存无痕与 TTL 清扫。</p>
      </a>
    </div>
  </section>
</div>
