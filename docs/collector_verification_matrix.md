# 采集器真实故障样本验证矩阵与未验证项说明（Collector Verification Matrix）

## 一、已通过真实历史故障响应回放验证的采集器（VERIFIED）

| 采集器类型 | 覆盖平台数 | 实测录制的真实历史故障样本来源 | 验证结论 |
| :--- | :---: | :--- | :--- |
| **`statuspage_v2`** | 23 家 | GitHub、Cloudflare、Claude、Vercel、Fly.io、npm、Discord、Supabase、Atlassian、Kimi 共 **434 条真实历史故障 JSON** | **已验证** |
| **`gcp_json` / `gworkspace_json`** | 2 家 | Google Cloud 与 Google Workspace 过去 12 个月 **37 条真实历史故障 JSON** | **已验证** |
| **`aws_health`** | 1 家 | `health.aws.amazon.com/public/currentevents` 真实 `UTF-16BE` 多服务故障载荷 | **已验证** |
| **`rss_feed`** | 7 家 | OpenAI、DeepSeek、Stripe、Docker Hub 共 **155 条真实历史故障 XML** | **已验证** |
| **`apple_jsonp`** | 1 家 | `system_status_en_US.js` Gzip 载荷内含真实 `Outage` 事件（`messageId: 2000005812`） | **已验证** |
| **三榜实时热搜采集器** | 百度/头条/B站 | 线上连续拉取解析 100 条实时热搜词条，正则防八卦噪音回放通过 | **接口解析已验证** |

---

## 二、明确标记为「未验证（UNVERIFIED）」的采集器及补全方案

| 采集器 / 平台 | 当前现状 | 无法用真实故障验证的原因 | 推荐补全方案 |
| :--- | :--- | :--- | :--- |
| **`m365_json`** (`Microsoft 365`) | 已修复原代码将 RSS XML 误作 JSON 解析的静默缺陷，支持 XML+JSON 双栈解析并过滤静态占位符。 | 公开 `/api/feed/mac` 仅在全局中断期间临时挂载故障条目，恢复后即清空，无匿名历史归档。 | 注册企业 Entra ID 只读应用（`ServiceHealth.Read.All`），调用 Microsoft Graph API `/v1.0/admin/serviceAnnouncement/healthOverviews`。 |
| **`slack_json` & `meta_json`** | 健康态 HTTP 200 解析通过。 | 接口仅返回当前时刻状态快照，不暴露历史故障数组。 | 叠加 `slack-status.com/feed/rss` 并在首次捕获非空故障响应时固化为离线测试样本。 |
| **国内三大云状态页** (`阿里云`/`华为云`/`腾讯云`) | 前端为动态 SPA 或存在脚本 TLS 校验限制，目前状态页本身未解析，仅由热搜共识间接覆盖。 | 无公开匿名历史故障 JSON 接口。 | 接入各云官方账号级健康事件 API（阿里云 CloudMonitor EventBridge、腾讯云 `DescribeEvents`、华为云 Cloud Eye / SMN）。 |
| **CAIDA IODA & Cloudflare Radar** | Globalping 已实测跑通；IODA 在部分网络易超时；Cloudflare Radar 需配置 `CLOUDFLARE_RADAR_TOKEN`。 | 依赖外部网络链路与个人 API Token。 | 按需配置环境变量 `CLOUDFLARE_RADAR_TOKEN`；IODA 建议在海外直连节点启用。 |
