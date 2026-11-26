from __future__ import annotations

import json
import logging
from urllib.parse import urlparse

from sentinel.collectors.utils import map_status_string, parse_any_datetime, strip_html
from sentinel.models import LifecycleStatus, NormalizedIncident, ProviderConfig, Severity
from sentinel.net import SplitHttpClient

logger = logging.getLogger("sentinel.collectors.statuspage_v2")


def _map_statuspage_impact(impact: str) -> Severity:
    val = (impact or "").strip().lower()
    if val == "critical":
        return Severity.CRITICAL
    if val == "major":
        return Severity.MAJOR
    if val == "minor":
        return Severity.MINOR
    return Severity.INFO


def parse_statuspage_incident(provider: ProviderConfig, inc: dict) -> NormalizedIncident:
    inc_id = str(inc.get("id", ""))
    impact_raw = str(inc.get("impact", "none"))
    severity = _map_statuspage_impact(impact_raw)
    status = map_status_string(str(inc.get("status", "investigating")))

    updates = inc.get("incident_updates") or []
    latest_body = ""
    updated_at_raw = inc.get("updated_at") or inc.get("created_at")
    if updates:
        latest = updates[0]
        latest_body = strip_html(str(latest.get("body", "")))
        updated_at_raw = latest.get("created_at") or latest.get("updated_at") or updated_at_raw
        if latest.get("status"):
            status = map_status_string(str(latest["status"]))

    comps = [str(c.get("name", "")).strip() for c in (inc.get("components") or []) if c.get("name")]

    # Blast-radius promotion: if >=3 components are in major_outage even when upstream tagged minor
    major_comp_count = sum(
        1 for c in (inc.get("components") or []) if str(c.get("status", "")).lower() == "major_outage"
    )
    if severity.rank < Severity.MAJOR.rank and major_comp_count >= 3:
        severity = Severity.MAJOR

    shortlink = str(inc.get("shortlink") or "").strip()
    page_url = provider.portal_url or f"https://{urlparse(provider.url).netloc}"
    status_url = shortlink or f"{page_url.rstrip('/')}/incidents/{inc_id}"

    started_at = parse_any_datetime(inc.get("created_at"))
    updated_at = parse_any_datetime(updated_at_raw)
    resolved_at = parse_any_datetime(inc.get("resolved_at")) if inc.get("resolved_at") else None
    if status == LifecycleStatus.RESOLVED and resolved_at is None:
        resolved_at = updated_at

    return NormalizedIncident(
        incident_uid=f"{provider.id}:{inc_id}",
        provider_id=provider.id,
        provider_name=provider.name,
        category=provider.category,
        severity=severity,
        status=status,
        raw_title=str(inc.get("name", "Service Incident")).strip(),
        raw_message=latest_body or str(inc.get("name", "")).strip(),
        raw_severity_label=impact_raw,
        affected_components=comps,
        affected_regions=["Global"],
        status_url=status_url,
        portal_url=page_url,
        started_at=started_at,
        updated_at=updated_at,
        resolved_at=resolved_at,
        source_type="official_api",
    )


async def collect_statuspage_v2(
    provider: ProviderConfig,
    http: SplitHttpClient,
    tracked_open_uids: set[str] | None = None,
) -> list[NormalizedIncident]:
    res = await http.fetch(provider.url, route=provider.route)
    if res.status_code != 200:
        raise RuntimeError(f"HTTP {res.status_code} from {provider.url}")

    data = json.loads(res.text())
    incidents_raw = data.get("incidents") or []
    results: list[NormalizedIncident] = []
    seen_uids: set[str] = set()

    for inc in incidents_raw:
        # Skip scheduled maintenance items inside incidents array
        if str(inc.get("impact", "")).lower() == "maintenance":
            continue
        parsed = parse_statuspage_incident(provider, inc)
        results.append(parsed)
        seen_uids.add(parsed.incident_uid)

    # Component-only silent major outage fallback (when >=3 non-group components are in major_outage without incident)
    if not results:
        major_comps = [
            str(c.get("name", "")).strip()
            for c in (data.get("components") or [])
            if not c.get("group", False) and str(c.get("status", "")).lower() == "major_outage"
        ]
        if len(major_comps) >= 3:
            page_info = data.get("page") or {}
            updated = parse_any_datetime(page_info.get("updated_at"))
            comp_uid = f"{provider.id}:comp-outage-{updated.strftime('%Y%m%d')}"
            results.append(
                NormalizedIncident(
                    incident_uid=comp_uid,
                    provider_id=provider.id,
                    provider_name=provider.name,
                    category=provider.category,
                    severity=Severity.MAJOR,
                    status=LifecycleStatus.INVESTIGATING,
                    raw_title=f"Multiple core components experiencing major outage ({len(major_comps)} components)",
                    raw_message="Affected components in major_outage state: " + ", ".join(major_comps[:10]),
                    raw_severity_label="major_outage (components)",
                    affected_components=major_comps[:12],
                    affected_regions=["Global"],
                    status_url=provider.portal_url,
                    portal_url=provider.portal_url,
                    started_at=updated,
                    updated_at=updated,
                    source_type="official_api",
                )
            )
            seen_uids.add(comp_uid)

    # Check if any previously tracked open incident disappeared from summary.json (meaning it just resolved!)
    missing_open = (tracked_open_uids or set()) - seen_uids
    if missing_open:
        incidents_url = provider.secondary_url or provider.url.replace("/summary.json", "/incidents.json")
        try:
            hist_res = await http.fetch(incidents_url, route=provider.route, use_conditional_cache=False)
            if hist_res.status_code == 200:
                hist_data = json.loads(hist_res.text())
                for inc in hist_data.get("incidents") or []:
                    uid = f"{provider.id}:{inc.get('id', '')}"
                    if uid in missing_open:
                        results.append(parse_statuspage_incident(provider, inc))
                        missing_open.discard(uid)
        except Exception as exc:
            logger.warning("Failed fetching resolved history for %s: %s", provider.id, exc)

    return results
