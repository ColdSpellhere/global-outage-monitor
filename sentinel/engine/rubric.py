from __future__ import annotations

import re
from dataclasses import dataclass, field
from sentinel.models import NormalizedIncident, ProviderConfig, Severity

# ==================== Dimension 1: Provider Industry Tier (0 - 20 pts) ====================
TIER_0_PROVIDERS = {
    # Global & China Hyperscalers / Core Edge
    "aws", "azure", "gcp", "cloudflare", "aliyun", "huaweicloud", "tencentcloud",
    # Frontier AI Foundations
    "openai", "claude", "deepseek", "gemini",
    # Global Core Dev & Enterprise Productivity
    "github", "m365", "gworkspace",
    # Super-Apps / Core Ecosystems
    "wechat", "alipay", "douyin", "tiktok", "youtube", "meta", "apple",
}

TIER_1_PROVIDERS = {
    "volcengine", "vercel", "docker", "npm", "pypi", "gitlab", "supabase", "mongodb",
    "datadog", "stripe", "slack", "zoom", "notion", "atlassian", "discord",
    "x_twitter", "steam", "feishu", "dingtalk", "wecom", "kimi", "cursor",
    "qwen", "doubao", "taobao_jd", "meituan_pdd", "xiaohongshu", "bilibili_weibo",
}
# Remaining specialized platforms -> Tier-2 (6 pts)

# ==================== Dimension 2: Geographic & Audience Scope (0 - 25 pts) ====================
_ISOLATED_POP_OR_COUNTRY_RE = re.compile(
    r"(\b("
    r"nrt|hnd|kix|sin|hkg|icn|syd|mel|bom|del|dxb|ruh|jnb|gru|eze|scl|"
    r"fra|cdg|ams|lhr|mad|mxp|waw|arn|hel|dub|iad|ewr|pdx|cle|sfo|"
    r"sjc|lax|sea|ord|dfw|mia|atl|bos|den|yyz|yvr|"
    r"[a-z]{3}\d|"  # Vercel / Edge PoP codes like iad1, sfo1, fra1, hnd1, sin1
    r"me-central-1|me-south-1|af-south-1|il-central-1|ap-south-2|eu-south-1|eu-south-2|ca-west-1|europe-west2|europe-west4|us-west1|"
    r"sweden central|uae north|uae central|south africa north|qatar central|israel central|poland central|"
    r"uk/au|in uk|in australia|in brazil|in india|in japan"
    r")\b)",
    re.IGNORECASE,
)

_CORE_MEGA_REGION_RE = re.compile(
    r"\b("
    r"us-east-1|n\.?\s*virginia|us-west-2|oregon|eu-west-1|ireland|ap-northeast-1|"
    r"east us|east us 2|west us 2|central us|west europe|"
    r"us-central1|us-east1|europe-west1|"
    r"cn-hangzhou|cn-shanghai|cn-beijing|cn-shenzhen|华东1|华东2|华北2|华南1"
    r")\b",
    re.IGNORECASE,
)

_SUBSET_AUDIENCE_RE = re.compile(
    r"(\b([1-9](\.\d+)?%\s+of|some customers|some users|some .* content|on android|on ios|subset of|small number of|small percentage|isolated|intermittent|possible issues|might see|may experience)\b|部分用户|少数用户|个别)",
    re.IGNORECASE,
)

_GLOBAL_MULTI_RE = re.compile(
    r"\b(global|worldwide|multiple regions|multi-region|all regions|across .* products|across multiple|widespread|all users|全站|全国|全球|多地域|大面积)\b",
    re.IGNORECASE,
)

# ==================== Dimension 3: Capability Criticality (0 - 25 pts + Hard Veto) ====================
_PERIPHERAL_VETO_RE = re.compile(
    r"("
    r"scheduled maintenance|planned maintenance|routine maintenance|undergoing maintenance|计划维护|例行维护|系统割接|"
    r"add-in|office add-in|excel, word, and powerpoint|browser extension|chrome extension|microsoft 365 connector|"
    r"scim provisioning|audit log|\bbilling\b|status page|documentation|support portal|community forum|"
    r"codex github reviews|re-routed|datacenter maintenance|age verification|k-id|"
    r"missing spam checks|banners indicating|conversation history may not|sidebar is empty|"
    r"google voice.*mms|missing account metadata|drains, observability|vmware engine|\bgcve\b|"
    r"ad accounts|kimi code|\botps\b|\bttft\b|响应生成速度|响应延迟升高|搜索请求|kimi fs"
    r")",
    re.IGNORECASE,
)

_DATA_PLANE_UNAFFECTED_RE = re.compile(
    r"(do not affect the serving of|does not affect .* edge|existing conversations remain functional|new conversations can still be created)",
    re.IGNORECASE,
)

_SECONDARY_FEATURE_RE = re.compile(
    r"("
    r"\b(git lfs|lfs|github pages|codespaces|copilot chat|dependabot|code scanning|discussions|wiki|"
    r"fine-tuning|batch api|playground|assistants playground|image edits|voice mode|"
    r"analytics|metrics delay|log delay|reporting|webhooks delay|notifications delay|search|"
    r"presence|dm delivery|package publish|npm publishing|admin console|directory api|"
    r"vmware engine|gcve|netapp volumes|kimi fs)\b|搜索请求|ttft|响应延迟升高"
    r")",
    re.IGNORECASE,
)

_CONTROL_PLANE_ONLY_RE = re.compile(
    r"\b(dashboard|console|control plane|management portal|admin center|管理控制台)\b",
    re.IGNORECASE,
)

# ==================== Dimension 4: Symptom Depth & Persistence (0 - 30 pts, Hard Floor >= 18) ====================
_HARD_OUTAGE_SYMPTOM_RE = re.compile(
    r"\b("
    r"outage|unavailable|unavailability|down|unreachable|total outage|complete outage|widespread|"
    r"multiple_services|service_outage|500|502|503|504|5xx|high error rate|failing|unable to access|cannot login|connection timeouts|"
    r"全面中断|严重故障|大面积故障|无法访问|无法登录|瘫痪|宕机|崩了|发不出消息|支付失败"
    r")\b",
    re.IGNORECASE,
)

_SOFT_DEGRADATION_ONLY_RE = re.compile(
    r"\b(degraded performance|degraded experience|elevated latency|increased latency|slowness|delayed|delays|intermittent)\b",
    re.IGNORECASE,
)


@dataclass
class RubricScore:
    total: int
    threshold: int
    should_alert: bool
    tier_score: int
    scope_score: int
    criticality_score: int
    depth_score: int
    veto_reason: str = ""
    breakdown_notes: list[str] = field(default_factory=list)

    def summary_line(self) -> str:
        if self.veto_reason:
            return f"SUPPRESS score={self.total}/{self.threshold} VETO({self.veto_reason})"
        verdict = "ALERT" if self.should_alert else "SUPPRESS"
        return (
            f"{verdict} score={self.total}/{self.threshold} "
            f"[tier={self.tier_score}, scope={self.scope_score}, "
            f"crit={self.criticality_score}, depth={self.depth_score}]"
        )


class OutageRubricEvaluator:
    """Calibrated 4-Dimensional Outage Rubric (Total 0-100) with Hard Depth & Criticality Floors.

    Dimensions:
      1. Provider Tier          (0 - 20): Tier-0=20, Tier-1=13, Tier-2=6
      2. Blast Scope            (0 - 25): Global/Multi=25, Unscoped=22, Single Mega-Region=20, Subset=8, Single Edge PoP=4
      3. Capability Criticality (0 - 25): Core Data Plane=25, Control Plane Only=10, Secondary Feature=6, Peripheral=0 (Veto)
      4. Symptom Depth          (0 - 30): Critical/Platform Outage=30, Major Hard Failure=22, Major Sustained=18, Minor/Soft=6

    Hard Non-Compensatory Gates ("宁可不报，绝不误报"):
      - Gate A: Peripheral/Maintenance/Data-Plane-Unaffected -> VETO
      - Gate B: Symptom Depth < 18 (e.g. upstream minor, UI banner, soft latency without hard failure) -> VETO
      - Gate C: Capability Criticality < 15 (secondary sub-features or dashboard-only without critical impact) -> VETO
    """

    def __init__(self, alert_threshold: int = 80) -> None:
        self.alert_threshold = alert_threshold

    def provider_tier_points(self, provider_id: str) -> tuple[int, str]:
        pid = provider_id.lower()
        if pid in TIER_0_PROVIDERS:
            return 20, "Tier-0"
        if pid in TIER_1_PROVIDERS:
            return 13, "Tier-1"
        return 6, "Tier-2"

    def evaluate(
        self,
        incident: NormalizedIncident,
        provider: ProviderConfig | None = None,
    ) -> RubricScore:
        notes: list[str] = []
        title = incident.raw_title or ""
        msg = incident.raw_message or ""
        comps_text = " ".join(incident.affected_components or [])
        regions_text = " ".join(incident.affected_regions or [])
        full_text = f"{title} {msg} {comps_text} {regions_text}"

        # Gate A1: Peripheral / Maintenance / Explicit Ignore
        m_veto = _PERIPHERAL_VETO_RE.search(full_text)
        if m_veto:
            if not (incident.severity == Severity.CRITICAL and _GLOBAL_MULTI_RE.search(title)):
                return RubricScore(0, self.alert_threshold, False, 0, 0, 0, 0, f"peripheral:{m_veto.group(1)[:28].lower()}")

        if provider and provider.ignore_keywords:
            low_blob = full_text.lower()
            for kw in provider.ignore_keywords:
                if kw.lower() in low_blob:
                    return RubricScore(0, self.alert_threshold, False, 0, 0, 0, 0, f"provider_ignore:{kw}")

        # Gate A2: Vendor explicitly confirms core data plane / edge traffic is NOT affected
        if _DATA_PLANE_UNAFFECTED_RE.search(msg) and incident.severity != Severity.CRITICAL:
            tier_pts, _ = self.provider_tier_points(incident.provider_id)
            return RubricScore(
                tier_pts + 22 + 8 + 10,
                self.alert_threshold,
                False,
                tier_pts,
                22,
                8,
                10,
                "data_plane_explicitly_unaffected",
            )

        # 1. Provider Tier (6 / 13 / 20)
        tier_pts, tier_note = self.provider_tier_points(incident.provider_id)
        notes.append(f"Tier={tier_pts}({tier_note})")

        # 2. Geographic & Audience Scope (4 / 8 / 20 / 22 / 25)
        edge_matches = set(m[0].lower() for m in _ISOLATED_POP_OR_COUNTRY_RE.findall(f"{title} {regions_text}"))
        core_matches = set(m.lower() for m in _CORE_MEGA_REGION_RE.findall(f"{title} {regions_text}"))

        if _GLOBAL_MULTI_RE.search(title) or len(core_matches) >= 2 or len(edge_matches) >= 3:
            scope_pts = 25
            notes.append("Scope=25(Global/Multi-Region)")
        elif len(edge_matches) >= 1 and not core_matches:
            scope_pts = 4
            notes.append(f"Scope=4(IsolatedPoP:{next(iter(edge_matches))})")
        elif _SUBSET_AUDIENCE_RE.search(title):
            scope_pts = 8
            notes.append("Scope=8(SubsetAudience)")
        elif len(core_matches) == 1:
            scope_pts = 20
            notes.append(f"Scope=20(CoreMegaRegion:{next(iter(core_matches))})")
        elif _SUBSET_AUDIENCE_RE.search(msg) and incident.severity != Severity.CRITICAL:
            scope_pts = 12
            notes.append("Scope=12(PartialBodyScope)")
        else:
            scope_pts = 22
            notes.append("Scope=22(PlatformWide)")

        # 3. Capability Criticality (6 / 10 / 25)
        has_secondary = bool(_SECONDARY_FEATURE_RE.search(f"{title} {comps_text}"))
        has_control_only = bool(_CONTROL_PLANE_ONLY_RE.search(title)) and not any(
            k in title.lower() for k in ("cdn", "proxy", "dns", "ec2", "s3", "compute", "chatgpt", "git", "outlook", "entra")
        )
        if has_secondary and not _GLOBAL_MULTI_RE.search(title):
            crit_pts = 6
            notes.append("Crit=6(SecondaryFeature)")
        elif has_control_only and incident.severity != Severity.CRITICAL:
            crit_pts = 10
            notes.append("Crit=10(ControlPlane/DashboardOnly)")
        else:
            crit_pts = 25
            notes.append("Crit=25(CoreService)")

        # 4. Symptom Depth & Persistence (4 / 8 / 18 / 22 / 30)
        duration_min = max(0.0, (incident.updated_at - incident.started_at).total_seconds() / 60.0)
        has_hard_symptom = bool(_HARD_OUTAGE_SYMPTOM_RE.search(full_text))
        is_soft_title = bool(_SOFT_DEGRADATION_ONLY_RE.search(title)) and not bool(_HARD_OUTAGE_SYMPTOM_RE.search(title))

        if incident.severity in (Severity.INFO, Severity.MINOR):
            depth_pts = 4
            notes.append("Depth=4(UpstreamMinor/Info)")
        elif incident.severity == Severity.CRITICAL:
            depth_pts = 30
            notes.append("Depth=30(Critical)")
        elif "partial outage" in title.lower() and scope_pts <= 8:
            depth_pts = 8
            notes.append("Depth=8(LocalizedPartialOutage)")
        elif is_soft_title and len(incident.affected_components) < 2:
            depth_pts = 10
            notes.append("Depth=10(SoftSingleDegradation)")
        elif has_hard_symptom:
            # Major + confirmed hard failure symptom ("outage", "unavailable", "5xx", "high error rate", >=2 components)
            depth_pts = 24 if (duration_min >= 12 or len(incident.affected_components) >= 2) else 20
            notes.append(f"Depth={depth_pts}(MajorHardFailure)")
        elif len(incident.affected_components) >= 2 and duration_min >= 15:
            depth_pts = 18
            notes.append("Depth=18(MultiComponentSustainedMajor)")
        else:
            depth_pts = 10
            notes.append("Depth=10(UnconfirmedSoftMajor)")

        total = tier_pts + scope_pts + crit_pts + depth_pts

        # Non-compensatory floors: never alert minor symptoms or secondary sub-features
        if depth_pts < 18:
            return RubricScore(total, self.alert_threshold, False, tier_pts, scope_pts, crit_pts, depth_pts, "depth_below_major_floor", notes)
        if crit_pts < 15:
            return RubricScore(total, self.alert_threshold, False, tier_pts, scope_pts, crit_pts, depth_pts, "non_core_capability", notes)

        return RubricScore(
            total=total,
            threshold=self.alert_threshold,
            should_alert=(total >= self.alert_threshold),
            tier_score=tier_pts,
            scope_score=scope_pts,
            criticality_score=crit_pts,
            depth_score=depth_pts,
            breakdown_notes=notes,
        )
