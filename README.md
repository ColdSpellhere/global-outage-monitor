# Global Outage Monitor

跨平台（Windows / Linux）7×24 小时**全球及国内重大互联网服务故障监测引擎**。纯确定性架构、零大模型依赖、内置多级高信噪比降噪与全生命周期追踪，支持通过控制台、JSONL 事件流或通用 HTTP Webhook 对接任意下游通知渠道。

## 核心特性

- **覆盖五大领域 70+ 头部服务商**：
  - **云基础设施 / CDN**：AWS、Microsoft Azure、Google Cloud (GCP)、Cloudflare、阿里云、华为云、腾讯云、火山引擎、百度智能云、DigitalOcean、Linode、Fastly、Vercel、Netlify、Render、Fly.io
  - **大模型与 AI 平台**：OpenAI、Anthropic (Claude)、DeepSeek、Google Gemini、Kimi (Moonshot)、Cursor、Groq、Perplexity、OpenRouter、Hugging Face、Together AI、通义千问、豆包、智谱清言、硅基流动、MiniMax
  - **研发工程与支付底座**：GitHub、GitLab、Bitbucket、Docker Hub、npm、PyPI、Crates.io、Supabase、MongoDB Atlas、Sentry、Datadog、Stripe
  - **企业办公与协同**：Microsoft 365 (Outlook / Teams / OneDrive)、Google Workspace (Gmail / Drive)、Slack、Zoom、Notion、Atlassian、Linear、Figma、飞书、钉钉、企业微信、WPS
  - **现象级 C 端生态**：Apple (iCloud / App Store)、Meta (WhatsApp / Instagram / Facebook)、Discord、Reddit、Epic Games、TikTok、YouTube、X、Steam、抖音、微信、支付宝、淘宝/京东、美团/拼多多、小红书、B站/微博/网易云
- **多协议确定性采集**：原生适配 Statuspage v2 JSON、AWS UTF-16 Health JSON、GCP/Workspace JSON、微软 M365 `/api/feed/mac`、Apple Gzip 状态源、官方 RSS/Atom，以及面向无公开 Status API 平台的 **百度/头条/B站三榜实时热搜语义雷达 + 多端点连续 5xx 合成拨测**。
- **高信噪比三级降噪**：自动过滤 `minor` 局部微瑕、边缘加载项异常、计划内维护公告、孤立冷门区域工单及娱乐/财经热搜噪音，仅放行重大级别故障。
- **SQLite 全生命周期状态机**：完整追踪 `故障爆发 ➔ 等级上调 / 关键阶段进展（带防刷屏节流）➔ 故障恢复同步（自动统计总历时）`，进程重启不丢状态、不重复触发。
- **双哨兵断网防误报保护（Dual Canary Guard）**：主动探测前先校验网络基准哨兵，本机断网或自定义代理失效时自动熔断，杜绝虚假大面积告警。
- **灵活的网络与下游扩展**：代理默认置空（海外服务器开箱直连；国内环境可自定义 `overseas_proxy` 实现国内外显式分流），支持标准 JSONL 落盘与通用 HTTP Webhook 回调，方便自由对接 Slack / 飞书 / 钉钉 / 企微 / Telegram / 自建告警平台。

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
  # 可选：若运行在境内网络需要代理访问海外状态页，填入如 "http://127.0.0.1:7890" 或 "socks5://127.0.0.1:1080"
  # 留空 "" 表示全直连；也可通过环境变量 OUTAGE_PROXY 覆盖
  overseas_proxy: ""

output:
  console_enabled: true
  console_format: "markdown"   # 可选 "markdown" 或 "json"
  jsonl_path: "data/events.jsonl"
  # 可选：自定义下游 Webhook（每次事件变化会 POST 标准化 JSON；也支持环境变量 OUTAGE_WEBHOOK_URL）
  webhook_url: ""
```

### 3. 运行与调试

```bash
# 查看已配置的全部 70+ 监控目标
python main.py list-providers

# 立即执行一轮全量巡检预览（不写库、不发 Webhook）
python main.py check-once --dry-run

# 临时指定代理执行单轮巡检
python main.py check-once --dry-run --proxy http://127.0.0.1:7890

# 按分类或指定厂商扫描
python main.py check-once --dry-run --category ai
python main.py check-once --dry-run --provider github,aws,deepseek,wechat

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

当配置了 `output.webhook_url` 时，系统会在故障爆发（`outbreak`）、等级上调（`escalated`）、关键进展（`progress`）与恢复（`resolved`）时发送如下 JSON：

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
