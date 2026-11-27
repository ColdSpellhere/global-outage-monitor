# Global Outage Monitor

跨平台（Windows / Linux）7×24 小时**全球及国内重大互联网服务故障监测引擎**。纯确定性架构、零大模型依赖，内置**四维量化判定标准（Rubric v2）**、**12 分钟驻留确认窗**、**服务依赖关系图根因聚合**与 **Globalping 多国多运营商辅助印证**，支持通过控制台、JSONL 事件流或通用 HTTP Webhook 对接任意下游通知渠道。

---

## 核心特性

- **覆盖五大领域 72 项头部监测目标**：
  - **云基础设施 / CDN**：AWS、Microsoft Azure、Google Cloud (GCP)、Cloudflare、阿里云、华为云、腾讯云、火山引擎、百度智能云、DigitalOcean、Linode、Fastly、Vercel、Netlify、Render、Fly.io
  - **大模型与 AI 平台**：OpenAI、Anthropic (Claude)、DeepSeek、Google Gemini、Kimi (Moonshot)、Cursor、Groq、Perplexity、OpenRouter、Hugging Face、Together AI、通义千问、豆包、智谱清言、硅基流动、MiniMax
  - **研发工程与支付底座**：GitHub、GitLab、Bitbucket、Docker Hub、npm、PyPI、Crates.io、Supabase、MongoDB Atlas、Sentry、Datadog、Stripe
  - **企业办公与协同**：Microsoft 365 (Outlook / Teams / OneDrive)、Google Workspace (Gmail / Drive)、Slack、Zoom、Notion、Atlassian、Linear、Figma、飞书、钉钉、企业微信、WPS
  - **现象级 C 端生态**：Apple (iCloud / App Store)、Meta (WhatsApp / Instagram / Facebook)、Discord、Reddit、Epic Games、TikTok、YouTube、X、Steam、抖音、微信、支付宝、淘宝/京东、美团/拼多多、小红书、B站/微博/网易云
- **四维非补偿量化判据（替代厂商自标等级）**：不再直接采信上游自标的 `major / critical`，按 **厂商体量 (`D1`, 0-20)**、**地域与受众影响面 (`D2`, 0-25)**、**核心功能度 (`D3`, 0-25, 硬门槛 `>=15`)**、**故障深度 (`D4`, 0-30, 硬门槛 `>=18`)** 综合打分（默认阈值 `80`，可在 `config.yaml` 自由调整），详见 [docs/severity_rubric.md](docs/severity_rubric.md)。
- **12 分钟驻留确认窗与阶段跃迁防刷屏**：除 `>=3` 个核心组件在 `t=0` 同时瘫痪的瞬发通道外，候选故障静默观察 12 分钟后再触发，过滤 1~10 分钟自动监控抖动；进展通知仅在真实阶段跃迁（`investigating -> identified -> monitoring`）时发出。
- **外部多点投票辅助印证（替代本机拨测）**：默认禁用本机端点拨测独立告警（`enable_standalone_probe_alerts: false`），接入 **Globalping** 全球分布式探针（要求 `>=3` 个不同国家且 `>=3` 个不同 ASN 同时失败才计为辅助佐证，永不单独触发告警），并预留 CAIDA IODA 与 Cloudflare Radar 交叉验证接口。
- **服务依赖关系图根因聚合**：维护 [config/dependency_graph.yaml](config/dependency_graph.yaml)，同一时间窗内上下游并发故障自动归并至根源事件输出，避免级联刷屏。
- **灵活的网络与下游扩展**：代理默认置空（海外节点开箱直连；境内环境可自定义 `overseas_proxy` 或环境变量 `OUTAGE_PROXY`），支持影子审计模式（`shadow_mode: true`）、标准 JSONL 事件流与通用 HTTP Webhook 回调。

---

## 准确性实证与历史回放实验数据（v2 vs. v1）

为量化评估系统在「宁可不报，绝不误报」原则下的真实表现，我们收集了过去 12 个月 **553 起真实故障事件**（[data/eval/labeled_incidents.jsonl](data/eval/labeled_incidents.jsonl)，含 10 起 AWS PES / Azure PIR / Cloudflare 官方事后复盘锚点 + 17 家公开状态页 543 起完整时间序列事件；人工复核标注应发正样本 **53 起**、不应发负样本 **500 起**），并通过确定性回放工具 [scripts/evaluate_replay.py](scripts/evaluate_replay.py) 按真实时间顺序回放评估（原始结果见 [data/eval/replay_results.json](data/eval/replay_results.json)，详版分析见 [docs/evaluation_report.md](docs/evaluation_report.md)）：

| 评估配置 | TP | FP (误报) | TN | FN (漏报) | 精确率 (Precision) | 总召回率 (Recall) | 官方复盘大事件召回 | 近 8 周平均消息数 | 检测延迟 P50 | 检测延迟 P90 |
| :--- | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| **v1 基线 (`v1_baseline`)**<br>直接采信厂商 `major/critical` + 20m 进展间隔 | 53 | **252** | 248 | 0 | **17.4%** (53/305) | 53/53 | 8/8 | **82.00 条/周**<br>(约 24 起/周) | 37.5s | 37.5s |
| **v2 阈值 80 (`v2_rubric_t80`，默认)**<br>高召回平衡档 + 12m 驻留窗 + 阶段跃迁 | 46 | **24** | 476 | 7 | **65.7%** (46/70) | **86.8%** (46/53) | **8/8** | **16.88 条/周**<br>(约 4.8 起/周) | 787.5s (13.1m) | 1791.2s (29.9m) |
| **v2 阈值 85 (`v2_rubric_t85`)**<br>高精确平衡档 | 46 | **9** | 491 | 7 | **83.6%** (46/55) | **86.8%** (46/53) | **8/8** | **14.88 条/周**<br>(约 4.2 起/周) | 787.4s (13.1m) | 1791.2s (29.9m) |
| **v2 阈值 89 (`v2_rubric_t89`)**<br>严格降噪档 | 35 | **6** | 494 | 18 | **85.4%** (35/41) | 66.0% (35/53) | 7/8 (87.5%) | **10.38 条/周**<br>(约 2.9 起/周) | 787.4s (13.1m) | 787.5s (13.1m) |
| **v2 阈值 92 (`v2_rubric_t92`)**<br>极严苛只报全网瘫痪档 | 25 | **3** | 497 | 28 | **89.3%** (25/28) | 47.2% (25/53) | 7/8 (87.5%) | **7.75 条/周**<br>(约 2.1 起/周) | 787.4s (13.1m) | 787.5s (13.1m) |

### 关键实验结论与已知边界
1. **误报显著下降**：在默认 `alert_rubric_threshold: 80` 下，误报从 v1 基线的 **`252 起` 降至 `24 起`**（精确率由 `17.4%` 提升至 **`65.7%`**），同时保持 **8/8 官方事后复盘大事件全命中** 与 `86.8%` 总体召回率；若更侧重极低误报，可将阈值调至 `85`（精确率 `83.6%`，召回率仍保持 `86.8%` 与 `8/8`）或 `89`（精确率 `85.4%`，仅 `6` 起误报）。
2. **检测延迟权衡**：启用 `12 分钟` 驻留确认窗后，普通单组件事件的检测延迟中位数（P50）为 `13.1 分钟`，而 `>=3` 个核心组件并发瘫痪的大事件仍保持 `37.5 秒` 瞬发通道。
3. **验证覆盖范围说明（诚实边界）**：采集器真实故障载荷回放核查表见 [docs/collector_verification_matrix.md](docs/collector_verification_matrix.md)。其中 `statuspage_v2`、`aws_health`、`gcp/gworkspace`、`rss_feed`、`apple_jsonp` 已通过真实历史故障样本验证；而 **Microsoft 365**（已修复原 RSS XML 解析缺陷，但无公开历史故障归档）、**Slack / Meta**（仅返回实时快照）、**国内三大云官方状态页**（动态 SPA 无公开匿名 JSON，目前仅靠热搜共识覆盖）及无历史快照的实时热搜通道，当前明确标为 **`UNVERIFIED`**，建议按文档指引接入官方企业健康 API 或开启 `shadow_mode: true` 前瞻性对账。

---

## 快速开始

### 1. 安装依赖

要求 Python 3.11+：

```bash
python -m venv .venv

# Linux / macOS
source .venv/bin/activate

# Windows PowerShell
.\.venv\Scripts\Activate.ps1

pip install -r requirements.txt
```

### 2. 自定义配置

复制配置模板并按你的运行环境调整：

```bash
cp config/config.example.yaml config/config.yaml
```

常用配置项说明（`config/config.yaml`）：

```yaml
network:
  # 可选：若运行在境内网络需要代理访问海外状态页，填入代理地址；留空 "" 表示全直连
  # 也可通过环境变量 OUTAGE_PROXY 覆盖
  overseas_proxy: ""

polling:
  # 四维量化评分阈值（0-100），默认 80（可选 80 / 85 / 89 / 92）
  alert_rubric_threshold: 80
  # 仅在故障阶段跃迁时输出进展
  progress_stage_change_only: true
  # 网关拨测永不单独触发告警
  enable_standalone_probe_alerts: false
  # 影子模式：为 true 时仅落盘对账，不发 Webhook
  shadow_mode: false

output:
  console_enabled: true
  console_format: "markdown"   # 可选 "markdown" 或 "json"
  jsonl_path: "data/events.jsonl"
  # 可选：自定义下游 Webhook（也支持环境变量 OUTAGE_WEBHOOK_URL）
  webhook_url: ""
```

### 3. 运行、测试与复现实验

```bash
# 查看已配置的全部监控目标
python main.py list-providers

# 立即执行一轮全量巡检预览（不写库、不发 Webhook）
python main.py check-once --dry-run

# 按分类或指定厂商扫描
python main.py check-once --dry-run --category ai
python main.py check-once --dry-run --provider github,aws,deepseek,wechat

# 运行单元测试
pytest -q

# 启动 7x24h 持续监测守护进程
python main.py run
```

---

## 7×24h 后台常驻部署

- **Linux (`systemd`)**：参考并按实际路径修改 [deploy/outage-monitor.service](deploy/outage-monitor.service) 后启用：
  ```bash
  sudo cp deploy/outage-monitor.service /etc/systemd/system/
  sudo systemctl enable --now outage-monitor
  ```
- **Windows (Task Scheduler 静默后台运行)**：
  ```powershell
  powershell -ExecutionPolicy Bypass -File .\deploy\install_windows_task.ps1
  ```

## Webhook 推送 JSON 格式示例

当配置了 `output.webhook_url` 时，系统会在故障爆发（`outbreak`）、等级上调（`escalated`）、阶段进展（`progress`）与恢复（`resolved`）时发送如下 JSON：

```json
{
  "event_type": "outbreak",
  "emitted_at": "2026-11-26T12:00:00+00:00",
  "title": "🌐 [外部服务故障快讯] GitHub 发生严重服务中断 (CRITICAL)",
  "markdown": "### 🌐 [外部服务故障快讯] ...",
  "duration_seconds": null,
  "incident": {
    "incident_uid": "github:5qj9j0p5g4cr",
    "provider_id": "github",
    "provider_name": "GitHub",
    "severity": "critical",
    "status": "investigating",
    "raw_title": "Investigating degraded experiences across GitHub products",
    "raw_message": "...",
    "affected_components": ["Git Operations", "Actions"],
    "status_url": "https://stspg.io/5qj9j0p5g4cr"
  }
}
```

## License

MIT License
