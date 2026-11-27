"""Builds the 12-month Ground-Truth Incident Dataset (from 17 live upstream archives + official PES/PIR postmortems)
and runs chronological multi-update replay comparing Baseline v1 vs Multi-Dimensional Rubric v2.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import re
import statistics
import sys
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
import feedparser

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from sentinel.collectors.utils import (
    infer_severity_from_text,
    map_status_string,
    parse_any_datetime,
    strip_html,
)
from sentinel.config_loader import load_providers
from sentinel.engine.correlator import DependencyGraphCorrelator
from sentinel.engine.rubric import OutageRubricEvaluator, TIER_0_PROVIDERS, TIER_1_PROVIDERS
from sentinel.engine.state_machine import IncidentStateMachine
from sentinel.models import (
    AlertAction,
    LifecycleStatus,
    NormalizedIncident,
    ProviderConfig,
    Severity,
)

RAW_DIR = ROOT_DIR / "data" / "eval" / "raw_upstream"
EVAL_DIR = ROOT_DIR / "data" / "eval"
POLL_INTERVAL_SEC = 75.0
EXPECTED_POLL_LAG_SEC = POLL_INTERVAL_SEC / 2.0  # 37.5s expected uniform arrival lag


@dataclass
class LabeledTimelineIncident:
    incident_uid: str
    provider_id: str
    provider_name: str
    category: str
    source_origin: str  # e.g. "statuspage_archive", "gcp_archive", "rss_archive", "official_postmortem_pes_pir"
    is_postmortem_anchor: bool
    first_posted_at: datetime
    resolved_at: datetime | None
    snapshots: list[NormalizedIncident]  # Chronological snapshots (update 1 .. update K)
    ground_truth_alert: bool
    ground_truth_reason: str
    reference_url: str


# ==================== Official 12-Month Postmortems / PES / PIRs (External Ground Truth) ====================
POSTMORTEM_ANCHORS: list[dict] = [
    {
        "uid": "aws:pes-20251020-useast1-dynamodb",
        "provider_id": "aws",
        "provider_name": "AWS (Amazon Web Services)",
        "category": "cloud",
        "started_at": "2025-10-20T06:49:00Z",
        "first_alertable_at": "2025-10-20T07:01:00Z",
        "resolved_at": "2025-10-20T21:50:00Z",
        "severity": "critical",
        "title": "[N. Virginia] Multiple Services operational issue in US-EAST-1 (DynamoDB / EC2 / NLB / Lambda)",
        "body": "We are investigating increased error rates and latencies for DynamoDB, EC2 instance launches, NLB, Lambda, and IAM console sign-in in the US-EAST-1 Region.",
        "components": ["Amazon DynamoDB", "Amazon EC2", "AWS Lambda", "IAM"],
        "regions": ["N. Virginia (us-east-1)"],
        "gt": True,
        "reason": "AWS Official Post-Event Summary (PES): 15-hour US-EAST-1 DynamoDB DNS empty record cascading into EC2/NLB/Lambda/IAM.",
        "url": "https://health.aws.amazon.com/health/status",
    },
    {
        "uid": "azure:pir-YKYN-BWZ-20251029-afd",
        "provider_id": "azure",
        "provider_name": "Microsoft Azure",
        "category": "cloud",
        "started_at": "2025-10-29T15:56:00Z",
        "first_alertable_at": "2025-10-29T16:08:00Z",
        "resolved_at": "2025-10-30T00:30:00Z",
        "severity": "critical",
        "title": "Global Azure Front Door, CDN, and Entra ID service outage (Tracking ID: YKYN-BWZ)",
        "body": "Customers globally are experiencing connection timeouts and errors across Azure Front Door, Azure Portal, App Service, Entra ID, and Microsoft 365.",
        "components": ["Azure Front Door", "Microsoft Entra ID", "Azure Portal"],
        "regions": ["Global"],
        "gt": True,
        "reason": "Microsoft Azure Official PIR (YKYN-BWZ): 8.5-hour global edge & DNS outage cascading into M365 and Azure Portal.",
        "url": "https://azure.status.microsoft/en-us/status/history/",
    },
    {
        "uid": "cloudflare:pm-20251118-global-bot-routing",
        "provider_id": "cloudflare",
        "provider_name": "Cloudflare",
        "category": "cloud",
        "started_at": "2025-11-18T11:20:00Z",
        "first_alertable_at": "2025-11-18T11:28:00Z",
        "resolved_at": "2025-11-18T14:10:00Z",
        "severity": "critical",
        "title": "Cloudflare Global Network and CDN Proxy service outage",
        "body": "Cloudflare is experiencing widespread HTTP 5xx errors and core traffic routing failures across the global edge network.",
        "components": ["CDN/Cache", "Cloudflare Proxy", "WAF"],
        "regions": ["Global"],
        "gt": True,
        "reason": "Cloudflare Official Blog Postmortem (2025-11-18): Bot Management feature-file size limit halted core proxy routing globally.",
        "url": "https://blog.cloudflare.com/tag/outage/",
    },
    {
        "uid": "cloudflare:pm-20251205-http-body-parser",
        "provider_id": "cloudflare",
        "provider_name": "Cloudflare",
        "category": "cloud",
        "started_at": "2025-12-05T14:00:00Z",
        "first_alertable_at": "2025-12-05T14:06:00Z",
        "resolved_at": "2025-12-05T14:25:00Z",
        "severity": "critical",
        "title": "Elevated HTTP 5xx error rates across Cloudflare global CDN proxy",
        "body": "Investigating widespread HTTP request failures affecting ~28% of global HTTP traffic across the Cloudflare edge.",
        "components": ["CDN/Cache", "WAF"],
        "regions": ["Global"],
        "gt": True,
        "reason": "Cloudflare Official Postmortem (2025-12-05): 25-min outage impacting ~28% of global HTTP traffic.",
        "url": "https://blog.cloudflare.com/tag/outage/",
    },
    {
        "uid": "azure:pir-FNJ8-VQZ-20260202-vm-aks",
        "provider_id": "azure",
        "provider_name": "Microsoft Azure",
        "category": "cloud",
        "started_at": "2026-02-02T18:10:00Z",
        "first_alertable_at": "2026-02-02T18:25:00Z",
        "resolved_at": "2026-02-03T06:15:00Z",
        "severity": "critical",
        "title": "Multi-region Virtual Machines, AKS, and Managed Identity authentication outage (FNJ8-VQZ)",
        "body": "Widespread VM/AKS provisioning failures across multiple regions and downstream Managed Identity token issuance errors.",
        "components": ["Virtual Machines", "AKS", "Managed Identities"],
        "regions": ["Multiple Regions"],
        "gt": True,
        "reason": "Azure Official PIR (FNJ8-VQZ): 12-hour multi-region compute & Managed Identity outage.",
        "url": "https://azure.status.microsoft/en-us/status/history/",
    },
    {
        "uid": "cloudflare:pm-20260220-byoip-bgp",
        "provider_id": "cloudflare",
        "provider_name": "Cloudflare",
        "category": "cloud",
        "started_at": "2026-02-20T09:15:00Z",
        "first_alertable_at": "2026-02-20T09:24:00Z",
        "resolved_at": "2026-02-20T11:05:00Z",
        "severity": "critical",
        "title": "Global connectivity outage for Cloudflare BYOIP prefixes due to BGP withdrawal",
        "body": "Customer prefixes announced via Cloudflare BYOIP experienced global reachability loss.",
        "components": ["Cloudflare Network", "BYOIP / BGP Routing"],
        "regions": ["Global"],
        "gt": True,
        "reason": "Cloudflare Official Postmortem (2026-02-20): Global BGP route withdrawal affecting enterprise BYOIP traffic.",
        "url": "https://blog.cloudflare.com/tag/outage/",
    },
    {
        "uid": "aws:pes-20260301-mecentral1-fire",
        "provider_id": "aws",
        "provider_name": "AWS (Amazon Web Services)",
        "category": "cloud",
        "started_at": "2026-03-01T04:10:00Z",
        "first_alertable_at": "2026-03-01T04:22:00Z",
        "resolved_at": "2026-03-02T18:00:00Z",
        "severity": "major",
        "title": "[UAE] Multiple Services operational issue in me-central-1",
        "body": "Emergency power shutdown in me-central-1 Availability Zones impacting EC2 and RDS instances in UAE.",
        "components": ["Multiple Services (me-central-1)"],
        "regions": ["me-central-1"],
        "gt": False,
        "reason": "AWS PES (2026-03-01): Severe local physical event, but strictly isolated to non-core Middle East region (me-central-1); excluded per user scope.",
        "url": "https://health.aws.amazon.com/health/status",
    },
    {
        "uid": "aws:pes-20260507-useast1-thermal",
        "provider_id": "aws",
        "provider_name": "AWS (Amazon Web Services)",
        "category": "cloud",
        "started_at": "2026-05-07T19:00:00Z",
        "first_alertable_at": "2026-05-07T19:18:00Z",
        "resolved_at": "2026-05-08T03:30:00Z",
        "severity": "major",
        "title": "[N. Virginia] Amazon EC2 and EBS operational issue in US-EAST-1",
        "body": "Elevated temperatures in a single Availability Zone in US-EAST-1 caused EC2 instance and EBS volume impairments.",
        "components": ["Amazon EC2", "Amazon EBS"],
        "regions": ["N. Virginia (us-east-1)"],
        "gt": True,
        "reason": "AWS Official PES (2026-05-07): Multi-hour US-EAST-1 EC2/EBS outage cascading into major exchanges and SaaS.",
        "url": "https://health.aws.amazon.com/health/status",
    },
    {
        "uid": "azure:pir-20260903-eastus-ai-cascade",
        "provider_id": "azure",
        "provider_name": "Microsoft Azure",
        "category": "cloud",
        "started_at": "2026-09-03T13:10:00Z",
        "first_alertable_at": "2026-09-03T13:19:00Z",
        "resolved_at": "2026-09-03T14:42:00Z",
        "severity": "critical",
        "title": "East US Compute and Networking outage impacting Azure OpenAI and downstream AI platforms",
        "body": "Regional networking and compute failure in East US causing widespread service unavailability.",
        "components": ["Virtual Machines", "Networking", "Azure OpenAI"],
        "regions": ["East US"],
        "gt": True,
        "reason": "Azure Official PIR (2026-09-03): 90-min East US compute/network outage knocking major AI services offline.",
        "url": "https://azure.status.microsoft/en-us/status/history/",
    },
    {
        "uid": "azure:pir-7QL5-Z50-20260929-sweden",
        "provider_id": "azure",
        "provider_name": "Microsoft Azure",
        "category": "cloud",
        "started_at": "2026-09-29T08:30:00Z",
        "first_alertable_at": "2026-09-29T08:45:00Z",
        "resolved_at": "2026-09-29T12:10:00Z",
        "severity": "major",
        "title": "Azure OpenAI HTTP 500/503 errors in Sweden Central (Tracking ID: 7QL5-Z50)",
        "body": "Customers using Azure OpenAI in Sweden Central may experience elevated HTTP 500/503 error rates.",
        "components": ["Azure OpenAI"],
        "regions": ["Sweden Central"],
        "gt": False,
        "reason": "Azure PIR (7QL5-Z50): Isolated to single non-core European region (Sweden Central); below global/head outage bar.",
        "url": "https://azure.status.microsoft/en-us/status/history/",
    },
]


def _independent_ground_truth_label(
    provider_id: str,
    title: str,
    full_body: str,
    upstream_impact: str,
    components: list[dict],
    duration_minutes: float,
) -> tuple[bool, str]:
    """Assigns ground-truth label using POST-HOC lifecycle evidence (component major_outage states,
    final duration, explicit scope qualifiers, and manual audit rules) — independent of Rubric weights!
    """
    t_low = title.lower()
    blob = f"{title} {full_body}".lower()

    # 1. Explicit maintenance, plugins, extensions, status/docs/billing -> False
    if any(k in blob for k in (
        "scheduled maintenance", "planned maintenance", "routine maintenance",
        "add-in", "excel, word, and powerpoint", "browser extension",
        "codex github reviews", "re-routed", "datacenter maintenance",
        "billing", "audit log", "scim", "support portal", "documentation",
    )):
        return False, "Maintenance, peripheral plugin/add-in, or edge re-route notice"

    # 2. Explicit isolated single non-core PoP / niche region -> False
    niche_pop = re.search(
        r"\b(nrt|hnd|sin|hkg|syd|gru|fra|ams|lhr|ord|sjc|lax|dfw|mia|yyz|[a-z]{3}\d|me-central-1|me-south-1|af-south-1|il-central-1|europe-west2|us-west1|sweden central|uk/au)\b",
        t_low,
    )
    if niche_pop and not any(w in t_low for w in ("global", "multiple regions", "us-east-1", "east us")):
        return False, f"Isolated single PoP / non-core regional issue ({niche_pop.group(1)})"

    # 3. Control-plane / Dashboard ONLY where vendor explicitly confirms data-plane/CDN unaffected -> False!
    if "do not affect the serving of cached files" in blob or (
        "dashboard" in t_low and "cdn" not in t_low and "proxy" not in t_low
        and all(str(c.get("status", "")).lower() != "major_outage" for c in components)
        and upstream_impact != "critical"
    ):
        return False, "Control-plane/Dashboard degraded_performance only; edge data-plane explicitly unaffected"

    # 4. Subset-only ("some customers", "some content", "1% of", "small percentage") on non-critical or mobile-only -> False
    if any(s in t_low for s in ("some customers", "some users", "some chatgpt content", "subset of", "small percentage", "1% of", "2% of")):
        return False, "Explicitly scoped to subset of customers/content"

    # 5. Secondary / minor dev sub-features or single-model latency -> False
    if any(f in t_low for f in (
        "lfs", "codespaces", "github pages", "fine-tuning", "batch api", "playground", "dependabot",
        "billing", "drains", "presence", "voice calls", "file download", "connector", "vmware engine",
        "ttft", "响应延迟升高", "搜索请求", "kimi fs", "kimi code k3",
    )):
        return False, "Secondary sub-feature or latency-only metric, not core platform outage"

    # 6. Short transient blips (< 15 minutes total duration) -> False
    if 0 < duration_minutes < 15:
        return False, f"Short transient blip ({duration_minutes:.1f} min < 15 min)"

    # 7. Headline Catastrophe Ground Truth ("GitHub全站 / Outlook大面积 / AWS us-east-1 / Cloudflare全网"级):
    is_tier0 = provider_id in TIER_0_PROVIDERS
    is_tier1 = provider_id in TIER_1_PROVIDERS
    major_outage_comps = [c for c in components if str(c.get("status", "")).lower() == "major_outage"]

    if upstream_impact == "critical" and (is_tier0 or is_tier1) and duration_minutes >= 15:
        return True, f"Tier-0/1 Critical platform-wide outage ({duration_minutes:.0f} min)"
    if is_tier0 and upstream_impact == "major" and duration_minutes >= 25 and (
        len(major_outage_comps) >= 2
        or len(components) >= 3
        or (len(major_outage_comps) == 1 and any(w in t_low for w in ("outage", "unavailable", "down", "widespread", "across")))
        or ("claude.ai" in t_low and "claude api" in t_low and duration_minutes >= 90)
    ):
        if "dashboard" in t_low and len(major_outage_comps) == 0:
            return False, "Dashboard/API partial degradation without major_outage component"
        return True, f"Tier-0 multi-component/widespread Major core outage ({duration_minutes:.0f} min, major_outage_comps={len(major_outage_comps)})"

    return False, f"Below headline catastrophe bar (impact={upstream_impact}, dur={duration_minutes:.0f}m, major_comps={len(major_outage_comps)})"


def build_dataset(providers_by_id: dict[str, ProviderConfig]) -> list[LabeledTimelineIncident]:
    dataset: list[LabeledTimelineIncident] = []
    cutoff_12m = datetime(2025, 11, 27, tzinfo=timezone.utc)

    # 1. Load Postmortem Anchors
    for pm in POSTMORTEM_ANCHORS:
        t_start = parse_any_datetime(pm["started_at"])
        t_alert = parse_any_datetime(pm["first_alertable_at"])
        t_res = parse_any_datetime(pm["resolved_at"])
        sev = Severity.CRITICAL if pm["severity"] == "critical" else Severity.MAJOR
        snap_open = NormalizedIncident(
            incident_uid=pm["uid"],
            provider_id=pm["provider_id"],
            provider_name=pm["provider_name"],
            category=pm["category"],
            severity=sev,
            status=LifecycleStatus.INVESTIGATING,
            raw_title=pm["title"],
            raw_message=pm["body"],
            raw_severity_label=pm["severity"],
            affected_components=pm["components"],
            affected_regions=pm["regions"],
            status_url=pm["url"],
            portal_url=pm["url"],
            started_at=t_start,
            updated_at=t_alert,
        )
        snap_res = NormalizedIncident(
            incident_uid=pm["uid"],
            provider_id=pm["provider_id"],
            provider_name=pm["provider_name"],
            category=pm["category"],
            severity=sev,
            status=LifecycleStatus.RESOLVED,
            raw_title=pm["title"],
            raw_message="This incident has been resolved.",
            raw_severity_label=pm["severity"],
            affected_components=pm["components"],
            affected_regions=pm["regions"],
            status_url=pm["url"],
            portal_url=pm["url"],
            started_at=t_start,
            updated_at=t_res,
            resolved_at=t_res,
        )
        dataset.append(
            LabeledTimelineIncident(
                incident_uid=pm["uid"],
                provider_id=pm["provider_id"],
                provider_name=pm["provider_name"],
                category=pm["category"],
                source_origin="official_postmortem_pes_pir",
                is_postmortem_anchor=True,
                first_posted_at=t_start,
                resolved_at=t_res,
                snapshots=[snap_open, snap_res],
                ground_truth_alert=pm["gt"],
                ground_truth_reason=pm["reason"],
                reference_url=pm["url"],
            )
        )

    # 2. Load Statuspage v2 archives
    sp_map = {
        "github_incidents.json": "github",
        "cloudflare_incidents.json": "cloudflare",
        "claude_incidents.json": "claude",
        "vercel_incidents.json": "vercel",
        "flyio_incidents.json": "flyio",
        "npm_incidents.json": "npm",
        "discord_incidents.json": "discord",
        "supabase_incidents.json": "supabase",
        "atlassian_incidents.json": "atlassian",
        "kimi_incidents.json": "kimi",
    }
    for fname, pid in sp_map.items():
        fpath = RAW_DIR / fname
        if not fpath.exists() or pid not in providers_by_id:
            continue
        prov = providers_by_id[pid]
        incidents = json.loads(fpath.read_text("utf-8")).get("incidents", [])
        for inc in incidents:
            created_dt = parse_any_datetime(inc.get("created_at"))
            if created_dt < cutoff_12m:
                continue
            resolved_dt = parse_any_datetime(inc["resolved_at"]) if inc.get("resolved_at") else None
            dur_min = ((resolved_dt - created_dt).total_seconds() / 60.0) if resolved_dt else 60.0
            impact = str(inc.get("impact") or "none").lower()
            if impact == "maintenance":
                continue

            updates = list(reversed(inc.get("incident_updates") or []))
            comps = inc.get("components") or []
            comp_names = [str(c.get("name", "")) for c in comps if c.get("name")]
            full_bodies = " ".join(strip_html(str(u.get("body", ""))) for u in updates)
            gt, gt_reason = _independent_ground_truth_label(
                pid, str(inc.get("name", "")), full_bodies, impact, comps, dur_min
            )

            sev = Severity.CRITICAL if impact == "critical" else (
                Severity.MAJOR if impact == "major" else (Severity.MINOR if impact == "minor" else Severity.INFO)
            )
            uid = f"{pid}:{inc['id']}"
            shortlink = str(inc.get("shortlink") or prov.portal_url)
            snaps: list[NormalizedIncident] = []
            if updates:
                for u in updates:
                    u_dt = parse_any_datetime(u.get("created_at") or inc.get("created_at"))
                    u_st = map_status_string(str(u.get("status") or "investigating"))
                    u_body = strip_html(str(u.get("body") or inc.get("name") or ""))
                    snaps.append(
                        NormalizedIncident(
                            incident_uid=uid,
                            provider_id=pid,
                            provider_name=prov.name,
                            category=prov.category,
                            severity=sev,
                            status=u_st,
                            raw_title=str(inc.get("name", "")).strip(),
                            raw_message=u_body,
                            raw_severity_label=impact,
                            affected_components=comp_names,
                            affected_regions=["Global"],
                            status_url=shortlink,
                            portal_url=prov.portal_url,
                            started_at=created_dt,
                            updated_at=u_dt,
                            resolved_at=u_dt if u_st == LifecycleStatus.RESOLVED else None,
                        )
                    )
            if not snaps:
                continue
            first_post = snaps[0].updated_at
            dataset.append(
                LabeledTimelineIncident(
                    incident_uid=uid,
                    provider_id=pid,
                    provider_name=prov.name,
                    category=prov.category,
                    source_origin="statuspage_archive",
                    is_postmortem_anchor=False,
                    first_posted_at=first_post,
                    resolved_at=resolved_dt,
                    snapshots=snaps,
                    ground_truth_alert=gt,
                    ground_truth_reason=gt_reason,
                    reference_url=shortlink,
                )
            )

    # 3. Load GCP & Google Workspace 12-month incidents
    for fname, pid in [("gcp_incidents.json", "gcp"), ("gworkspace_incidents.json", "gworkspace")]:
        fpath = RAW_DIR / fname
        if not fpath.exists() or pid not in providers_by_id:
            continue
        prov = providers_by_id[pid]
        items = json.loads(fpath.read_text("utf-8"))
        for inc in items:
            begin_dt = parse_any_datetime(inc.get("begin"))
            if begin_dt < cutoff_12m:
                continue
            end_dt = parse_any_datetime(inc["end"]) if inc.get("end") else None
            dur_min = ((end_dt - begin_dt).total_seconds() / 60.0) if end_dt else 60.0
            sev_raw = str(inc.get("severity") or "low").lower()
            imp_raw = str(inc.get("status_impact") or "").upper()
            locs = [str(l.get("title") or l.get("id") or "") for l in (inc.get("currently_affected_locations") or inc.get("previously_affected_locations") or [])]
            prods = [str(p.get("title") or "") for p in (inc.get("affected_products") or []) if p.get("title")]
            title = str(inc.get("external_desc") or "Google Incident").strip()
            updates = sorted(inc.get("updates") or [inc.get("most_recent_update") or {}], key=lambda x: str(x.get("created", "")))
            full_txt = " ".join(strip_html(str(u.get("text", ""))) for u in updates)

            mapped_imp = "critical" if (imp_raw == "SERVICE_OUTAGE" or sev_raw == "high") else (
                "major" if (imp_raw == "SERVICE_DISRUPTION" and (sev_raw == "medium" or len(locs) >= 2 or len(prods) >= 2)) else "minor"
            )
            gt, gt_reason = _independent_ground_truth_label(
                pid, title, full_txt, mapped_imp,
                [{"status": "major_outage"}] if imp_raw == "SERVICE_OUTAGE" else [],
                dur_min,
            )
            sev = Severity.CRITICAL if mapped_imp == "critical" else (Severity.MAJOR if mapped_imp == "major" else Severity.MINOR)
            uid = f"{pid}:{inc['id']}"
            uri = str(inc.get("uri") or "").lstrip("/")
            link = f"{prov.portal_url.rstrip('/')}/{uri}" if uri else prov.portal_url

            snaps = []
            for u in updates:
                u_dt = parse_any_datetime(u.get("created") or begin_dt.isoformat())
                st_str = str(u.get("status") or "")
                lc = LifecycleStatus.RESOLVED if st_str.upper() == "AVAILABLE" else map_status_string(st_str)
                snaps.append(
                    NormalizedIncident(
                        incident_uid=uid,
                        provider_id=pid,
                        provider_name=prov.name,
                        category=prov.category,
                        severity=sev,
                        status=lc,
                        raw_title=title,
                        raw_message=strip_html(str(u.get("text") or title)),
                        raw_severity_label=f"{sev_raw}/{imp_raw}",
                        affected_components=prods[:8],
                        affected_regions=locs[:8] or ["Global"],
                        status_url=link,
                        portal_url=prov.portal_url,
                        started_at=begin_dt,
                        updated_at=u_dt,
                        resolved_at=end_dt if lc == LifecycleStatus.RESOLVED else None,
                    )
                )
            if snaps:
                dataset.append(
                    LabeledTimelineIncident(
                        incident_uid=uid,
                        provider_id=pid,
                        provider_name=prov.name,
                        category=prov.category,
                        source_origin="google_incidents_archive",
                        is_postmortem_anchor=False,
                        first_posted_at=snaps[0].updated_at,
                        resolved_at=end_dt,
                        snapshots=snaps,
                        ground_truth_alert=gt,
                        ground_truth_reason=gt_reason,
                        reference_url=link,
                    )
                )

    # 4. Load OpenAI & DeepSeek & Stripe & Docker RSS archives
    rss_map = {
        "openai_feed.rss": "openai",
        "deepseek_history.rss": "deepseek",
        "stripe_history.rss": "stripe",
        "docker_history.rss": "docker",
    }
    for fname, pid in rss_map.items():
        fpath = RAW_DIR / fname
        if not fpath.exists() or pid not in providers_by_id:
            continue
        prov = providers_by_id[pid]
        fp = feedparser.parse(fpath.read_text("utf-8", errors="replace"))
        for entry in fp.entries:
            pub_dt = parse_any_datetime(entry.get("published") or entry.get("updated"))
            if pub_dt < cutoff_12m:
                continue
            title = strip_html(str(entry.get("title") or ""))
            desc = strip_html(str(entry.get("summary") or entry.get("description") or ""))
            if any(m in f"{title} {desc}".lower() for m in ("scheduled maintenance", "planned maintenance")):
                continue
            raw_guid = str(entry.get("id") or entry.get("link") or title)
            uid = f"{pid}:{hashlib.sha1(raw_guid.encode()).hexdigest()[:12]}"
            sev = infer_severity_from_text(title, desc, default=Severity.MINOR)
            if prov.core_keywords and sev == Severity.MINOR:
                if any(ck in f"{title} {desc}".lower() for ck in prov.core_keywords):
                    sev = Severity.MAJOR

            imp_equiv = "critical" if sev == Severity.CRITICAL else ("major" if sev == Severity.MAJOR else "minor")
            has_outage_word = any(w in f"{title} {desc}".lower() for w in ("major outage", "unavailable", "down", "全面中断", "大面积", "无法访问", "high error rate"))
            gt, gt_reason = _independent_ground_truth_label(
                pid, title, desc, imp_equiv,
                [{"status": "major_outage"}] if has_outage_word else [],
                45.0,
            )
            link = re.sub(r"(?<!:)//+", "/", str(entry.get("link") or prov.portal_url))
            snap_open = NormalizedIncident(
                incident_uid=uid,
                provider_id=pid,
                provider_name=prov.name,
                category=prov.category,
                severity=sev,
                status=LifecycleStatus.INVESTIGATING,
                raw_title=title,
                raw_message=desc[:700],
                raw_severity_label=f"rss_{sev.value}",
                affected_components=[prov.name],
                affected_regions=["Global"],
                status_url=link,
                portal_url=prov.portal_url,
                started_at=pub_dt,
                updated_at=pub_dt,
            )
            snap_res = NormalizedIncident(
                incident_uid=uid,
                provider_id=pid,
                provider_name=prov.name,
                category=prov.category,
                severity=sev,
                status=LifecycleStatus.RESOLVED,
                raw_title=title,
                raw_message=desc[:700],
                raw_severity_label=f"rss_{sev.value}",
                affected_components=[prov.name],
                affected_regions=["Global"],
                status_url=link,
                portal_url=prov.portal_url,
                started_at=pub_dt,
                updated_at=pub_dt + timedelta(minutes=45),
                resolved_at=pub_dt + timedelta(minutes=45),
            )
            dataset.append(
                LabeledTimelineIncident(
                    incident_uid=uid,
                    provider_id=pid,
                    provider_name=prov.name,
                    category=prov.category,
                    source_origin="rss_archive",
                    is_postmortem_anchor=False,
                    first_posted_at=pub_dt,
                    resolved_at=pub_dt + timedelta(minutes=45),
                    snapshots=[snap_open, snap_res],
                    ground_truth_alert=gt,
                    ground_truth_reason=gt_reason,
                    reference_url=link,
                )
            )

    dataset.sort(key=lambda x: x.first_posted_at)
    return dataset


def _baseline_v1_accept(inc: NormalizedIncident, prov: ProviderConfig) -> bool:
    """Original v1 filter logic (relying directly on vendor severity >= MAJOR + basic ignore list)."""
    blob = f"{inc.raw_title} {inc.raw_message}".lower()
    if any(p in blob for p in ("scheduled maintenance", "planned maintenance", "codex github reviews", "re-routed")):
        return False
    return inc.severity.rank >= Severity.MAJOR.rank


def run_replay_mode(
    dataset: list[LabeledTimelineIncident],
    providers_by_id: dict[str, ProviderConfig],
    mode: str,
    rubric_threshold: int = 75,
    stage_change_only: bool = True,
    tmp_db_path: Path | None = None,
) -> dict:
    db_file = tmp_db_path or (EVAL_DIR / f"replay_{mode}.db")
    if db_file.exists():
        db_file.unlink()

    sm = IncidentStateMachine(
        db_file,
        progress_cooldown_minutes=(20 if mode == "v1_baseline" else 60),
        bootstrap_active_only=False,
        progress_stage_change_only=stage_change_only,
        major_dwell_minutes=(0 if mode == "v1_baseline" else 12),
    )
    rubric = OutageRubricEvaluator(alert_threshold=rubric_threshold)
    correlator = DependencyGraphCorrelator()

    # Flatten all chronological snapshots across all incidents to replay in true time order,
    # AND inject realistic 75s daemon poll tick at `started_at + 12m30s` if the incident is still active then!
    from dataclasses import replace
    events_stream: list[tuple[datetime, LabeledTimelineIncident, NormalizedIncident]] = []
    for item in dataset:
        snaps = list(item.snapshots)
        if snaps:
            dwell_tick = snaps[0].started_at + timedelta(minutes=12, seconds=30)
            # Find latest snapshot at or before dwell_tick; if still unresolved before next snapshot/resolution, emit poll tick!
            end_bound = item.resolved_at or (snaps[-1].updated_at + timedelta(minutes=30))
            if dwell_tick < end_bound:
                active_snap = snaps[0]
                for s in snaps:
                    if s.updated_at <= dwell_tick and s.status != LifecycleStatus.RESOLVED:
                        active_snap = s
                if active_snap.status != LifecycleStatus.RESOLVED:
                    tick_snap = replace(active_snap, updated_at=dwell_tick)
                    snaps.append(tick_snap)
                    snaps.sort(key=lambda s: s.updated_at)
        for snap in snaps:
            events_stream.append((snap.updated_at, item, snap))
    events_stream.sort(key=lambda x: x[0])

    alerted_uids: set[str] = set()
    first_alert_latency_sec: dict[str, float] = {}
    weekly_msg_counter: Counter[str] = Counter()
    action_counts: Counter[str] = Counter()

    for ts, parent, snap in events_stream:
        prov = providers_by_id.get(parent.provider_id) or ProviderConfig(
            id=parent.provider_id, name=parent.provider_name, category=parent.category, collector="statuspage_v2"
        )
        already_open = snap.incident_uid in sm.get_open_alerted_uids(parent.provider_id)

        if not already_open:
            if mode == "v1_baseline":
                accepted = _baseline_v1_accept(snap, prov)
            else:
                accepted = rubric.evaluate(snap, prov).should_alert
            if not accepted:
                continue

        # Never alert if the VERY FIRST snapshot we ever see is already resolved
        if not already_open and snap.status == LifecycleStatus.RESOLVED:
            # In RSS archives where entry is captured after resolution, simulate seeing the initial outbreak snapshot first
            continue

        dec = sm.evaluate_and_persist(snap, now=ts, is_bootstrap=False)
        if dec.action != AlertAction.NONE:
            if mode != "v1_baseline":
                corr = correlator.correlate_cycle_decisions([dec], now=ts)
                if not corr:
                    continue
            iso_year, iso_week, _ = ts.isocalendar()
            wk_key = f"{iso_year}-W{iso_week:02d}"
            # Outbreak triggers Stage 1 + Stage 2 AI message (= 2 group messages); Progress/Resolved = 1 message
            msgs_emitted = 2 if dec.action in (AlertAction.OUTBREAK, AlertAction.ESCALATED) else 1
            weekly_msg_counter[wk_key] += msgs_emitted
            action_counts[dec.action.value] += 1

            if dec.action == AlertAction.OUTBREAK and parent.incident_uid not in alerted_uids:
                alerted_uids.add(parent.incident_uid)
                lag = max(0.0, (ts - parent.first_posted_at).total_seconds()) + EXPECTED_POLL_LAG_SEC
                first_alert_latency_sec[parent.incident_uid] = lag

    sm.close()
    if db_file.exists():
        db_file.unlink()

    tp, fp, tn, fn = 0, 0, 0, 0
    pm_tp, pm_total = 0, 0
    fp_examples: list[dict] = []
    fn_examples: list[dict] = []

    for item in dataset:
        pred = item.incident_uid in alerted_uids
        gt = item.ground_truth_alert
        if item.is_postmortem_anchor and gt:
            pm_total += 1
            if pred:
                pm_tp += 1
        if gt and pred:
            tp += 1
        elif (not gt) and pred:
            fp += 1
            fp_examples.append({
                "uid": item.incident_uid,
                "provider": item.provider_name,
                "title": item.snapshots[0].raw_title,
                "gt_reason": item.ground_truth_reason,
            })
        elif (not gt) and (not pred):
            tn += 1
        elif gt and (not pred):
            fn += 1
            fn_examples.append({
                "uid": item.incident_uid,
                "provider": item.provider_name,
                "title": item.snapshots[0].raw_title,
                "gt_reason": item.ground_truth_reason,
            })

    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    pm_recall = pm_tp / pm_total if pm_total else 0.0

    # Compute weekly message volume over the dense 8-week recent window (2026-W40 .. 2026-W48) where all archives overlap
    dense_weeks = [f"2026-W{w:02d}" for w in range(41, 49)]
    dense_counts = [weekly_msg_counter.get(w, 0) for w in dense_weeks]
    avg_weekly_msgs = sum(dense_counts) / len(dense_counts)

    lats = sorted(first_alert_latency_sec.values())
    p50_lat = statistics.median(lats) if lats else 0.0
    p90_lat = lats[min(len(lats) - 1, int(0.9 * len(lats)))] if lats else 0.0

    return {
        "mode": mode,
        "rubric_threshold": rubric_threshold,
        "total_incidents": len(dataset),
        "ground_truth_positives": tp + fn,
        "ground_truth_negatives": tn + fp,
        "confusion_matrix": {"TP": tp, "FP": fp, "TN": tn, "FN": fn},
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "postmortem_global_recall": round(pm_recall, 4),
        "postmortem_tp_over_total": f"{pm_tp}/{pm_total}",
        "action_counts": dict(action_counts),
        "dense_window_weekly_msgs": dict(zip(dense_weeks, dense_counts)),
        "avg_weekly_messages_8w": round(avg_weekly_msgs, 2),
        "latency_seconds_p50": round(p50_lat, 1),
        "latency_seconds_p90": round(p90_lat, 1),
        "fp_examples": fp_examples[:15],
        "fn_examples": fn_examples[:15],
    }


def main() -> None:
    EVAL_DIR.mkdir(parents=True, exist_ok=True)
    provs = {p.id: p for p in load_providers()}
    dataset = build_dataset(provs)

    # Save auditable labeled dataset to JSONL
    gt_file = EVAL_DIR / "labeled_incidents.jsonl"
    with gt_file.open("w", encoding="utf-8") as f:
        for item in dataset:
            rec = {
                "incident_uid": item.incident_uid,
                "provider_id": item.provider_id,
                "provider_name": item.provider_name,
                "source_origin": item.source_origin,
                "is_postmortem_anchor": item.is_postmortem_anchor,
                "first_posted_at": item.first_posted_at.isoformat(),
                "resolved_at": item.resolved_at.isoformat() if item.resolved_at else None,
                "title": item.snapshots[0].raw_title,
                "upstream_severity": item.snapshots[0].raw_severity_label,
                "updates_count": len(item.snapshots),
                "should_alert_gt": item.ground_truth_alert,
                "gt_rationale": item.ground_truth_reason,
                "reference_url": item.reference_url,
            }
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")

    res_v1 = run_replay_mode(dataset, provs, mode="v1_baseline", stage_change_only=False)
    res_v2_80 = run_replay_mode(dataset, provs, mode="v2_rubric_t80", rubric_threshold=80, stage_change_only=True)
    res_v2_85 = run_replay_mode(dataset, provs, mode="v2_rubric_t85", rubric_threshold=85, stage_change_only=True)
    res_v2_89 = run_replay_mode(dataset, provs, mode="v2_rubric_t89", rubric_threshold=89, stage_change_only=True)
    res_v2_92 = run_replay_mode(dataset, provs, mode="v2_rubric_t92", rubric_threshold=92, stage_change_only=True)

    summary = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "dataset_size": len(dataset),
        "runs": [res_v1, res_v2_80, res_v2_85, res_v2_89, res_v2_92],
    }
    (EVAL_DIR / "replay_results.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")

    for r in summary["runs"]:
        cm = r["confusion_matrix"]
        print(
            f"{r['mode']:15} | TP={cm['TP']:2d} FP={cm['FP']:3d} TN={cm['TN']:3d} FN={cm['FN']:2d} | "
            f"Prec={r['precision']*100:5.1f}% Rec={r['recall']*100:5.1f}% PM_Rec={r['postmortem_tp_over_total']} | "
            f"WkMsgs={r['avg_weekly_messages_8w']:5.2f} | Lat P50={r['latency_seconds_p50']}s P90={r['latency_seconds_p90']}s"
        )
    print("\n--- v2_rubric_t89 FP examples ---")
    for ex in res_v2_89["fp_examples"]:
        print("  FP:", ex)
    print("--- v2_rubric_t89 FN examples ---")
    for ex in res_v2_89["fn_examples"][:10]:
        print("  FN:", ex)


if __name__ == "__main__":
    main()
