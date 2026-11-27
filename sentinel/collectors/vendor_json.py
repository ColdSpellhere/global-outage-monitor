from __future__ import annotations

import gzip
import json
import logging
from datetime import datetime, timedelta, timezone

from sentinel.collectors.utils import (
    infer_severity_from_text,
    map_status_string,
    parse_any_datetime,
    strip_html,
)
from sentinel.models import LifecycleStatus, NormalizedIncident, ProviderConfig, Severity
from sentinel.net import SplitHttpClient

logger = logging.getLogger("sentinel.collectors.vendor_json")

AWS_TIER1_REGIONS = {
    "n. virginia",
    "us-east-1",
    "oregon",
    "us-west-2",
    "ireland",
    "eu-west-1",
    "frankfurt",
    "eu-central-1",
    "tokyo",
    "ap-northeast-1",
    "singapore",
    "ap-southeast-1",
    "hong kong",
    "ap-east-1",
    "global",
}

AWS_CORE_SERVICES = (
    "multiple_services",
    "multipleservices",
    "ec2",
    "s3",
    "iam",
    "cloudfront",
    "route53",
    "rds",
    "eks",
    "lambda",
    "dynamodb",
    "elb",
    "vpc",
    "sts",
    "bedrock",
)

APPLE_CORE_SERVICES = (
    "icloud",
    "app store",
    "apple id",
    "sign in with apple",
    "apple account",
    "apple pay",
    "apple music",
    "imessage",
    "facetime",
    "testflight",
)


def _decode_bytes_flexible(raw: bytes) -> str:
    if raw.startswith(b"\x1f\x8b"):
        raw = gzip.decompress(raw)
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace")
    return raw.decode("utf-8", errors="replace")


async def collect_aws_health(
    provider: ProviderConfig,
    http: SplitHttpClient,
    tracked_open_uids: set[str] | None = None,
) -> list[NormalizedIncident]:
    res = await http.fetch(provider.url, route=provider.route)
    if res.status_code != 200:
        raise RuntimeError(f"AWS Health HTTP {res.status_code}")

    txt = _decode_bytes_flexible(res.content).strip()
    if not txt:
        return []
    events = json.loads(txt)
    cutoff = datetime.now(timezone.utc) - timedelta(days=7)
    results: list[NormalizedIncident] = []

    for ev in events:
        arn = str(ev.get("arn") or ev.get("id") or "")
        if not arn:
            continue
        uid = f"{provider.id}:{arn}"
        started_at = parse_any_datetime(ev.get("date"))
        if started_at < cutoff and uid not in (tracked_open_uids or set()):
            continue

        status_code = str(ev.get("status", "")).strip()
        # In AWS public currentevents: status "3" (or resolved keyword) indicates resolved
        is_resolved = status_code in ("2", "3")
        event_log = ev.get("event_log") or []
        latest_msg = str(ev.get("description") or ev.get("summary") or "")
        updated_at = started_at
        if isinstance(event_log, list) and event_log:
            # Sort or pick latest timestamp entry
            latest_entry = max(event_log, key=lambda x: int(str(x.get("timestamp", "0")) or 0))
            latest_msg = strip_html(str(latest_entry.get("message") or latest_entry.get("summary") or latest_msg))
            updated_at = parse_any_datetime(latest_entry.get("timestamp") or started_at.timestamp())
            if str(latest_entry.get("status", "")).strip() in ("2", "3") or "resolved" in latest_msg.lower():
                is_resolved = True

        svc_label = str(ev.get("service_name") or ev.get("service") or "AWS Service").strip()
        region_label = str(ev.get("region_name") or "Global").strip()
        summary = str(ev.get("summary") or f"{svc_label} operational issue").strip()

        arn_lower = f"{arn} {svc_label}".lower()
        region_lower = region_label.lower()
        is_multi = "multiple_services" in arn_lower or "multiple services" in arn_lower
        is_core_svc = any(k in arn_lower for k in AWS_CORE_SERVICES)
        is_tier1_reg = any(r in region_lower for r in AWS_TIER1_REGIONS)

        if is_multi and is_tier1_reg:
            severity = Severity.CRITICAL
        elif is_multi or (is_core_svc and is_tier1_reg) or status_code == "1":
            severity = Severity.MAJOR
        else:
            severity = Severity.MINOR

        lc_status = LifecycleStatus.RESOLVED if is_resolved else map_status_string(latest_msg)
        if not is_resolved and lc_status == LifecycleStatus.RESOLVED:
            lc_status = LifecycleStatus.MONITORING

        results.append(
            NormalizedIncident(
                incident_uid=uid,
                provider_id=provider.id,
                provider_name=provider.name,
                category=provider.category,
                severity=severity,
                status=lc_status,
                raw_title=f"[{region_label}] {summary}",
                raw_message=latest_msg or summary,
                raw_severity_label="MULTIPLE_SERVICES" if is_multi else f"aws_status_{status_code}",
                affected_components=[svc_label],
                affected_regions=[region_label],
                status_url=provider.portal_url,
                portal_url=provider.portal_url,
                started_at=started_at,
                updated_at=updated_at,
                resolved_at=updated_at if lc_status == LifecycleStatus.RESOLVED else None,
                source_type="official_api",
            )
        )
    return results


async def collect_google_incidents(
    provider: ProviderConfig,
    http: SplitHttpClient,
    tracked_open_uids: set[str] | None = None,
) -> list[NormalizedIncident]:
    res = await http.fetch(provider.url, route=provider.route)
    if res.status_code != 200:
        raise RuntimeError(f"Google Status HTTP {res.status_code}")

    items = json.loads(_decode_bytes_flexible(res.content))
    cutoff = datetime.now(timezone.utc) - timedelta(days=7)
    results: list[NormalizedIncident] = []
    base_portal = provider.portal_url.rstrip("/")

    for inc in items[:60]:
        inc_id = str(inc.get("id") or inc.get("number") or "")
        if not inc_id:
            continue
        uid = f"{provider.id}:{inc_id}"
        started_at = parse_any_datetime(inc.get("begin") or inc.get("created"))
        if started_at < cutoff and uid not in (tracked_open_uids or set()):
            continue

        end_raw = inc.get("end")
        mru = inc.get("most_recent_update") or {}
        mru_text = strip_html(str(mru.get("text") or inc.get("external_desc") or ""))
        updated_at = parse_any_datetime(mru.get("created") or inc.get("modified") or inc.get("begin"))

        is_resolved = bool(end_raw) or str(mru.get("status", "")).upper() == "AVAILABLE"
        lc_status = LifecycleStatus.RESOLVED if is_resolved else map_status_string(str(mru.get("status") or mru_text))

        sev_raw = str(inc.get("severity") or "").lower()
        impact_raw = str(inc.get("status_impact") or "").upper()
        locs = [
            str(loc.get("title") or loc.get("id") or "")
            for loc in (inc.get("currently_affected_locations") or inc.get("previously_affected_locations") or [])
            if loc.get("title") or loc.get("id")
        ]
        prods = [
            str(p.get("title") or "")
            for p in (inc.get("affected_products") or [])
            if p.get("title")
        ]

        if impact_raw == "SERVICE_OUTAGE" or sev_raw == "high":
            severity = Severity.CRITICAL
        elif impact_raw == "SERVICE_DISRUPTION" and (sev_raw == "medium" or len(locs) >= 2 or len(prods) >= 2):
            severity = Severity.MAJOR
        else:
            severity = Severity.MINOR

        uri = str(inc.get("uri") or "").lstrip("/")
        status_url = f"{base_portal}/{uri}" if uri else provider.portal_url

        results.append(
            NormalizedIncident(
                incident_uid=uid,
                provider_id=provider.id,
                provider_name=provider.name,
                category=provider.category,
                severity=severity,
                status=lc_status,
                raw_title=str(inc.get("external_desc") or "Google Service Incident").strip(),
                raw_message=mru_text,
                raw_severity_label=f"{sev_raw or 'unknown'}/{impact_raw or 'INCIDENT'}",
                affected_components=prods[:10],
                affected_regions=locs[:10] or ["Global"],
                status_url=status_url,
                portal_url=provider.portal_url,
                started_at=started_at,
                updated_at=updated_at,
                resolved_at=parse_any_datetime(end_raw) if end_raw else (updated_at if is_resolved else None),
                source_type="official_api",
            )
        )
    return results


async def collect_m365_status(
    provider: ProviderConfig,
    http: SplitHttpClient,
    tracked_open_uids: set[str] | None = None,
) -> list[NormalizedIncident]:
    """Parses Microsoft 365 / Admin Center public status feeds (/api/feed/mac & /ppac).
    Empirical check confirmed `/api/feed/mac` returns RSS 2.0 XML (with a static healthy placeholder item
    when no public outage is active), while supporting JSON fallback if Microsoft switches serialization.
    """
    import feedparser
    import hashlib

    urls = [u for u in (provider.url, provider.secondary_url) if u]
    results: list[NormalizedIncident] = []
    seen_uids: set[str] = set()
    any_feed_succeeded = False
    last_err = ""

    for feed_url in urls:
        res = await http.fetch(feed_url, route=provider.route)
        if res.status_code != 200:
            last_err = f"HTTP {res.status_code} from {feed_url}"
            continue

        txt = _decode_bytes_flexible(res.content).strip()
        if not txt or txt.lower().startswith("<!doctype html"):
            last_err = f"SchemaDrift: HTML returned from {feed_url}"
            continue

        # Branch A: RSS / Atom XML (actual live format of status.cloud.microsoft/api/feed/mac)
        if txt.startswith("<?xml") or "<rss" in txt[:200] or "<feed" in txt[:200]:
            fp = feedparser.parse(txt)
            any_feed_succeeded = True
            for entry in fp.entries or []:
                title = strip_html(str(entry.get("title") or "")).strip()
                desc = strip_html(str(entry.get("summary") or entry.get("description") or "")).strip()
                # Skip Microsoft's static "healthy" placeholder card
                if "this site is updated when service issues are preventing" in desc.lower():
                    continue
                if title.lower() in ("microsoft admin center", "power platform admin center") and not desc:
                    continue

                guid = str(entry.get("id") or entry.get("guid") or title)
                short_id = hashlib.sha1(guid.encode("utf-8")).hexdigest()[:12]
                uid = f"{provider.id}:{short_id}"
                if uid in seen_uids:
                    continue
                seen_uids.add(uid)

                lc_status = map_status_string(f"{title} {desc}")
                sev = infer_severity_from_text(title, desc, default=Severity.MAJOR)
                pub_dt = parse_any_datetime(entry.get("published") or entry.get("updated"))
                results.append(
                    NormalizedIncident(
                        incident_uid=uid,
                        provider_id=provider.id,
                        provider_name=provider.name,
                        category=provider.category,
                        severity=sev,
                        status=lc_status,
                        raw_title=title,
                        raw_message=desc or title,
                        raw_severity_label="M365_RSS_Advisory",
                        affected_components=["Microsoft 365 / Outlook / Teams"],
                        affected_regions=["Global"],
                        status_url=str(entry.get("link") or provider.portal_url),
                        portal_url=provider.portal_url,
                        started_at=pub_dt,
                        updated_at=pub_dt,
                        resolved_at=pub_dt if lc_status == LifecycleStatus.RESOLVED else None,
                        source_type="official_rss",
                    )
                )
            continue

        # Branch B: JSON payload
        payload = json.loads(txt)
        any_feed_succeeded = True
        items = payload if isinstance(payload, list) else (
            payload.get("Incidents")
            or payload.get("Posts")
            or payload.get("Services")
            or payload.get("value")
            or []
        )
        if isinstance(payload, dict) and not items and payload.get("Status"):
            if str(payload.get("Status")).lower() not in ("healthy", "normal", "ok", "available", "good"):
                items = [payload]

        for item in items:
            if not isinstance(item, dict):
                continue
            raw_status = str(item.get("Status") or item.get("status") or item.get("Classification") or "")
            if raw_status.lower() in ("healthy", "normal", "ok", "available", "good", "serviceoperational"):
                continue
            inc_id = str(item.get("Id") or item.get("id") or item.get("IncidentId") or item.get("Name") or "m365-active")
            uid = f"{provider.id}:{inc_id}"
            if uid in seen_uids:
                continue
            seen_uids.add(uid)

            title = str(item.get("Title") or item.get("FeatureName") or item.get("Name") or "Microsoft 365 Service Disruption").strip()
            msgs = item.get("Messages") or item.get("Updates") or []
            if isinstance(msgs, list) and msgs:
                last_m = msgs[-1]
                body = strip_html(str(last_m.get("MessageText") or last_m.get("Body") or last_m))
            else:
                body = strip_html(str(item.get("Description") or item.get("Message") or title))

            lc_status = map_status_string(raw_status or body)
            sev = infer_severity_from_text(title, body, default=Severity.MAJOR)
            started_at = parse_any_datetime(item.get("StartTime") or item.get("CreatedTime"))
            updated_at = parse_any_datetime(item.get("LastUpdatedTime") or item.get("UpdatedTime") or started_at.timestamp())

            results.append(
                NormalizedIncident(
                    incident_uid=uid,
                    provider_id=provider.id,
                    provider_name=provider.name,
                    category=provider.category,
                    severity=sev,
                    status=lc_status,
                    raw_title=title,
                    raw_message=body,
                    raw_severity_label=raw_status or "M365_Public_Advisory",
                    affected_components=list(item.get("AffectedServices") or ["Microsoft 365 / Outlook / Teams"]),
                    affected_regions=["Global"],
                    status_url=provider.portal_url,
                    portal_url=provider.portal_url,
                    started_at=started_at,
                    updated_at=updated_at,
                    resolved_at=updated_at if lc_status == LifecycleStatus.RESOLVED else None,
                    source_type="official_api",
                )
            )

    if not any_feed_succeeded and last_err:
        raise RuntimeError(last_err)

    # Auto-resolve previously tracked open M365 incidents once cleared from Microsoft public status feed
    for open_uid in (tracked_open_uids or set()) - seen_uids:
        now = datetime.now(timezone.utc)
        results.append(
            NormalizedIncident(
                incident_uid=open_uid,
                provider_id=provider.id,
                provider_name=provider.name,
                category=provider.category,
                severity=Severity.MAJOR,
                status=LifecycleStatus.RESOLVED,
                raw_title="Microsoft 365 public service status cleared",
                raw_message="Microsoft public status portal (status.cloud.microsoft) now reports all services healthy.",
                raw_severity_label="resolved",
                affected_components=["Microsoft 365"],
                affected_regions=["Global"],
                status_url=provider.portal_url,
                portal_url=provider.portal_url,
                started_at=now,
                updated_at=now,
                resolved_at=now,
                source_type="official_api",
            )
        )
    return results


async def collect_apple_status(
    provider: ProviderConfig,
    http: SplitHttpClient,
    tracked_open_uids: set[str] | None = None,
) -> list[NormalizedIncident]:
    res = await http.fetch(provider.url, route=provider.route)
    if res.status_code != 200:
        raise RuntimeError(f"Apple Status HTTP {res.status_code}")

    txt = _decode_bytes_flexible(res.content).strip()
    if txt.startswith("jsonCallback("):
        txt = txt[len("jsonCallback(") :].rstrip("; \r\n")
        if txt.endswith(")"):
            txt = txt[:-1]

    data = json.loads(txt)
    results: list[NormalizedIncident] = []
    cutoff = datetime.now(timezone.utc) - timedelta(days=3)

    for svc in data.get("services") or []:
        svc_name = str(svc.get("serviceName") or "").strip()
        is_core = any(k in svc_name.lower() for k in APPLE_CORE_SERVICES)
        for ev in svc.get("events") or []:
            msg_id = str(ev.get("messageId") or "")
            if not msg_id:
                continue
            uid = f"{provider.id}:{msg_id}"
            started_at = parse_any_datetime(ev.get("epochStartDate") or ev.get("startDate"))
            if started_at < cutoff and uid not in (tracked_open_uids or set()):
                continue

            ev_status = str(ev.get("eventStatus") or "").lower()
            status_type = str(ev.get("statusType") or "").lower()
            users_affected = str(ev.get("usersAffected") or "")
            msg = strip_html(str(ev.get("message") or ""))

            is_resolved = ev_status in ("resolved", "completed") or bool(ev.get("epochEndDate"))
            lc_status = LifecycleStatus.RESOLVED if is_resolved else LifecycleStatus.INVESTIGATING

            if status_type == "outage" and is_core:
                severity = Severity.CRITICAL if "all" in users_affected.lower() else Severity.MAJOR
            elif status_type == "outage" or (is_core and "all" in users_affected.lower()):
                severity = Severity.MAJOR
            else:
                severity = Severity.MINOR

            end_dt = parse_any_datetime(ev.get("epochEndDate")) if ev.get("epochEndDate") else None
            updated_at = end_dt or parse_any_datetime(ev.get("datePosted") or started_at.timestamp())

            results.append(
                NormalizedIncident(
                    incident_uid=uid,
                    provider_id=provider.id,
                    provider_name=provider.name,
                    category=provider.category,
                    severity=severity,
                    status=lc_status,
                    raw_title=f"{svc_name}: {ev.get('statusType', 'Incident')}",
                    raw_message=f"{msg} ({users_affected})".strip(" ()"),
                    raw_severity_label=f"{ev.get('statusType', 'Issue')}",
                    affected_components=[svc_name],
                    affected_regions=["Global"],
                    status_url=provider.portal_url,
                    portal_url=provider.portal_url,
                    started_at=started_at,
                    updated_at=updated_at,
                    resolved_at=end_dt if is_resolved else None,
                    source_type="official_api",
                )
            )
    return results


async def collect_slack_status(
    provider: ProviderConfig,
    http: SplitHttpClient,
    tracked_open_uids: set[str] | None = None,
) -> list[NormalizedIncident]:
    res = await http.fetch(provider.url, route=provider.route)
    if res.status_code != 200:
        raise RuntimeError(f"Slack Status HTTP {res.status_code}")

    data = json.loads(_decode_bytes_flexible(res.content))
    results: list[NormalizedIncident] = []
    seen_uids: set[str] = set()

    for inc in data.get("active_incidents") or []:
        inc_id = str(inc.get("id") or "")
        uid = f"{provider.id}:{inc_id}"
        seen_uids.add(uid)
        inc_type = str(inc.get("type") or "incident").lower()
        severity = Severity.CRITICAL if inc_type == "outage" else (
            Severity.MAJOR if inc_type == "incident" else Severity.MINOR
        )
        notes = inc.get("notes") or []
        latest_body = strip_html(str(notes[0].get("body", ""))) if notes else str(inc.get("title", ""))
        started_at = parse_any_datetime(inc.get("date_created"))
        updated_at = parse_any_datetime(inc.get("date_updated") or started_at.timestamp())
        lc_status = map_status_string(str(inc.get("status") or "active"))
        if lc_status == LifecycleStatus.RESOLVED and str(inc.get("status", "")).lower() == "active":
            lc_status = LifecycleStatus.INVESTIGATING

        results.append(
            NormalizedIncident(
                incident_uid=uid,
                provider_id=provider.id,
                provider_name=provider.name,
                category=provider.category,
                severity=severity,
                status=lc_status,
                raw_title=str(inc.get("title") or "Slack Incident"),
                raw_message=latest_body,
                raw_severity_label=inc_type,
                affected_components=list(inc.get("services") or ["Slack"]),
                affected_regions=["Global"],
                status_url=str(inc.get("url") or provider.portal_url),
                portal_url=provider.portal_url,
                started_at=started_at,
                updated_at=updated_at,
                source_type="official_api",
            )
        )

    if str(data.get("status", "")).lower() == "ok":
        now = datetime.now(timezone.utc)
        for open_uid in (tracked_open_uids or set()) - seen_uids:
            results.append(
                NormalizedIncident(
                    incident_uid=open_uid,
                    provider_id=provider.id,
                    provider_name=provider.name,
                    category=provider.category,
                    severity=Severity.MAJOR,
                    status=LifecycleStatus.RESOLVED,
                    raw_title="Slack incident resolved",
                    raw_message="Slack status API now reports all services operational (status: ok).",
                    raw_severity_label="resolved",
                    affected_components=["Slack"],
                    affected_regions=["Global"],
                    status_url=provider.portal_url,
                    portal_url=provider.portal_url,
                    started_at=now,
                    updated_at=now,
                    resolved_at=now,
                    source_type="official_api",
                )
            )
    return results


async def collect_meta_status(
    provider: ProviderConfig,
    http: SplitHttpClient,
    tracked_open_uids: set[str] | None = None,
) -> list[NormalizedIncident]:
    res = await http.fetch(provider.url, route=provider.route)
    if res.status_code != 200:
        raise RuntimeError(f"Meta Status HTTP {res.status_code}")

    orgs = json.loads(_decode_bytes_flexible(res.content))
    major_svcs: list[str] = []
    details: list[str] = []
    for org in orgs:
        org_name = str(org.get("name") or "")
        for svc in org.get("services") or []:
            st = str(svc.get("status") or "").lower()
            if "major" in st or "outage" in st:
                label = f"{org_name} - {svc.get('name', '')}".strip(" -")
                major_svcs.append(label)
                details.append(f"{label}: {svc.get('status')}")

    now = datetime.now(timezone.utc)
    results: list[NormalizedIncident] = []
    uid = f"{provider.id}:meta-major-{now.strftime('%Y%m%d')}"
    if major_svcs:
        results.append(
            NormalizedIncident(
                incident_uid=uid,
                provider_id=provider.id,
                provider_name=provider.name,
                category=provider.category,
                severity=Severity.CRITICAL if len(major_svcs) >= 3 else Severity.MAJOR,
                status=LifecycleStatus.INVESTIGATING,
                raw_title=f"Meta major service disruption ({len(major_svcs)} services)",
                raw_message="; ".join(details[:10]),
                raw_severity_label="Major Disruptions",
                affected_components=major_svcs[:10],
                affected_regions=["Global"],
                status_url=provider.portal_url,
                portal_url=provider.portal_url,
                started_at=now,
                updated_at=now,
                source_type="official_api",
            )
        )
    else:
        for open_uid in tracked_open_uids or set():
            results.append(
                NormalizedIncident(
                    incident_uid=open_uid,
                    provider_id=provider.id,
                    provider_name=provider.name,
                    category=provider.category,
                    severity=Severity.MAJOR,
                    status=LifecycleStatus.RESOLVED,
                    raw_title="Meta service disruption resolved",
                    raw_message="Meta Status dashboard reports no active major disruptions.",
                    raw_severity_label="No Known Issues",
                    affected_components=["Meta Services"],
                    affected_regions=["Global"],
                    status_url=provider.portal_url,
                    portal_url=provider.portal_url,
                    started_at=now,
                    updated_at=now,
                    resolved_at=now,
                    source_type="official_api",
                )
            )
    return results
