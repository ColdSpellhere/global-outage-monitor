# 重大互联网服务故障量化判定标准（Severity Rubric v2）

## 1. 为什么不能直接使用厂商自标等级（Vendor Impact）

对过去 12 个月 **553 条真实上游状态事件** 的回放统计表明，直接使用厂商自标的 `impact in (major, critical)` 会产生严重的尺度失真（基线精确率仅 **17.4% (53/305)**，近 8 周平均刷屏 **82.00 条/周**）：

1. **自动化阈值直连状态页导致瞬时假 Critical**：部分平台自动监控机器人会在 1~4 分钟瞬时延迟波动时直接创建 `impact: critical` 工单，几分钟内自动恢复，不具备行业级故障属性。
2. **局部单节点异常被标为 Major**：例如 Fly.io 将仅波及东京单区域部分宿主的 *“NRT partial outage”* 标为 `major`；Vercel 将华盛顿单节点日志延迟 *“Delays in Drains... in Washington (iad1)”* 标为 `major`。
3. **控制面降级与边缘加载项被标为 Major**：例如 Anthropic 将 Mac 版 Office 插件消失标为 `major`；Cloudflare 将不影响全球 CDN/安全边缘转发的控制台与 API 性能降级标为 `major`。

---

## 2. 四维非补偿量化评分模型（0–100 分 + 三道硬否决门 + 驻留确认窗）

代码实现位于 [sentinel/engine/rubric.py](../sentinel/engine/rubric.py) 与 [sentinel/engine/state_machine.py](../sentinel/engine/state_machine.py)。总分 `Total = D1 + D2 + D3 + D4`（满分 100 分），默认阈值为 **`80 分`**（可按团队噪音容忍度在 `80 / 85 / 89 / 92` 间调节），且必须同时通过三道**非补偿性硬门槛**（防止大厂的轻微毛病靠“体量分”凑够总分）：

### 维度一：厂商体量与行业基座层级（`D1: Provider Tier`，`0–20 分`）
| 层级 | 分值 | 定义与代表平台 |
| :--- | :---: | :--- |
| **Tier-0（全球/国民级数字底座）** | **20 分** | `AWS`、`Azure`、`GCP`、`Cloudflare`、`阿里云`、`华为云`、`腾讯云`、`OpenAI`、`Claude`、`DeepSeek`、`Gemini`、`GitHub`、`Microsoft 365`、`Google Workspace`、`微信`、`支付宝`、`抖音`、`TikTok`、`YouTube`、`Meta`、`Apple` |
| **Tier-1（主流研发/协作/商业生态）** | **13 分** | `Docker`、`npm`、`PyPI`、`GitLab`、`Vercel`、`Supabase`、`MongoDB`、`Datadog`、`Stripe`、`Slack`、`Zoom`、`Notion`、`Atlassian`、`Discord`、`X`、`Steam`、`飞书`、`钉钉`、`企微`、`Kimi`、`Cursor`、`通义千问`、`豆包`、`火山引擎` 等 |
| **Tier-2（垂直/区域开发者服务）** | **6 分** | `Fly.io`、`Render`、`Netlify`、`DigitalOcean`、`Linode`、`Fastly`、`Groq`、`Perplexity`、`OpenRouter`、`Hugging Face`、`Together`、`智谱`、`硅基流动`、`MiniMax`、`Bitbucket`、`Crates.io`、`Sentry`、`Linear`、`Figma` 等 |

### 维度二：地域与受众影响面（`D2: Blast Scope`，`0–25 分`）
| 范围等级 | 分值 | 判定条件 |
| :--- | :---: | :--- |
| **全球 / 跨多核心区域** | **25 分** | 明确波及全球、`>= 2` 个核心大区同时异常，或多热榜并发命中 |
| **全平台未限定地域** | **22 分** | 未限定局部地域且无小比例受众限定词的平台级事件 |
| **单一核心枢纽大区（Mega-Region）** | **20 分** | `AWS us-east-1 / us-west-2`、`Azure East US / Central US`、`GCP us-central1`、`阿里云 华东1/华北2` 等核心枢纽区 |
| **明确小比例/局部受众子集** | **8 分** | 标题含 `some customers`、`subset of`、`1% of`、`intermittent`、`部分用户` 等受限表述 |
| **单一非核心区域 / 单一边缘机场节点** | **4 分** | 单一 PoP 机场码（如 `NRT`、`FRA`、`iad1`）或孤立非核心区（`me-central-1`、`Sweden Central` 等） |

### 维度三：受影响功能核心度（`D3: Capability Criticality`，`0–25 分` + 硬门槛 `>= 15 分`）
| 功能层级 | 分值 | 判定条件 |
| :--- | :---: | :--- |
| **核心数据面 / 主业务链路** | **25 分** | 计算/存储/网络/CDN转发/DNS解析、大模型主对话与推理 API、Git 读写/Actions/包拉取、核心登录鉴权、收发信/IM消息、核心支付 |
| **纯控制面 / 管理后台** | **10 分** | 仅涉及 `Dashboard`、`Admin Console`、`Control Plane`（低于硬门槛 15 分；若官方明确声明数据面不受影响直接短路否决） |
| **次要子功能 / 单一外围特性** | **6 分** | `Git LFS`、`Pages`、`Codespaces`、`Fine-tuning`、`Package Publish`、`VMware Engine`、单一搜索工具或延迟指标（低于硬门槛 15 分） |
| **边缘插件 / 计费 / 计划维护** | **0 分（硬否决）** | `Scheduled maintenance`、`Office add-in`、浏览器插件、计费后台、审计日志延迟、单机房重路由通知 |

### 维度四：故障深度与驻留确认（`D4: Symptom Depth`，`0–30 分` + 硬门槛 `>= 18 分` + `12分钟`驻留窗）
| 故障深度 | 分值 | 判定条件 |
| :--- | :---: | :--- |
| **Critical / 全链路中断** | **30 分** | 官方定级 `critical` / `SERVICE_OUTAGE` / `MULTIPLE_SERVICES`，且非次要子功能 |
| **Major 硬故障（持续或跨组件）** | **20–24 分** | 含明确硬故障特征词（`outage`、`unavailable`、`5xx`、`high error rate`、`unable to access`、`宕机`、`崩了`），持续 `>= 12 分钟` 或跨多组件计 24 分 |
| **多组件持续降级** | **18 分** | `>= 2` 个组件同时异常且持续 `>= 15 分钟` |
| **轻微波动 / 单纯延迟 / Minor** | **4–10 分** | 上游 `minor`、单纯 `degraded performance` / `elevated latency` 或局部 `partial outage`（低于硬门槛 18 分，直接拦截） |

---

## 3. 典型真实案例量化评估

### 案例一：Fly.io `NRT partial outage`（`01M8CN67SN72188N1Z5VQAT74A`）
- **事实依据**：厂商自标 `major`，原文为 *"A subset of hosts in the NRT (Tokyo) region are currently unreachable. Apps running on other hosts in the region are unaffected."*
- **逐项打分**：`D1=6`（Tier-2）+ `D2=4`（东京单节点部分宿主）+ `D3=25`（宿主可达性）+ `D4=8`（局部 `partial outage`）➔ **`43 / 80`（触发 `depth_below_major_floor` 硬否决）➔ 不应发告警**。

### 案例二：Cloudflare `Cloudflare Dashboard and Cloudflare API service issues`（`xiqj67vl5pqm`）
- **事实依据**：厂商自标 `major`，受影响组件 `Dashboard` 与 `API` 均为 `degraded_performance`，原文首句声明 *"These issues do not affect the serving of cached files via the Cloudflare CDN or other security features at the Cloudflare Edge."*
- **逐项打分**：`D1=20`（Tier-0）+ `D2=22`（全局控制台）+ `D3=8~10`（纯控制面且数据面未受损）+ `D4=10~18` ➔ **`60 / 80`（触发 `data_plane_explicitly_unaffected` 与 `non_core_capability` 否决）➔ 不应发告警**。对比回放 Cloudflare `2025-11-18` 与 `2025-12-05` 全球边缘数据面中断均得分 **`100 / 80`** 正常告警。
