from __future__ import annotations

import html
import re
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime

from sentinel.models import LifecycleStatus, Severity

_TAG_RE = re.compile(r"<[^>]+>")
_WS_RE = re.compile(r"[ \t]+")
_MULTI_NL_RE = re.compile(r"\n{3,}")


def strip_html(raw_html: str) -> str:
    if not raw_html:
        return ""
    text = re.sub(r"<br\s*/?>", "\n", raw_html, flags=re.IGNORECASE)
    text = re.sub(r"</p\s*>", "\n", text, flags=re.IGNORECASE)
    text = re.sub(r"</li\s*>", "\n", text, flags=re.IGNORECASE)
    text = _TAG_RE.sub("", text)
    text = html.unescape(text)
    lines = [_WS_RE.sub(" ", ln).strip() for ln in text.splitlines()]
    cleaned = "\n".join(ln for ln in lines if ln)
    return _MULTI_NL_RE.sub("\n\n", cleaned).strip()


def parse_any_datetime(val: str | int | float | None) -> datetime:
    if val is None or val == "":
        return datetime.now(timezone.utc)
    if isinstance(val, (int, float)):
        ts = float(val)
        if ts > 1e12:
            ts /= 1000.0
        return datetime.fromtimestamp(ts, tz=timezone.utc)
    s = str(val).strip()
    if s.isdigit():
        ts = float(s)
        if ts > 1e12:
            ts /= 1000.0
        return datetime.fromtimestamp(ts, tz=timezone.utc)
    # Try ISO 8601
    try:
        iso_s = s.replace("Z", "+00:00")
        dt = datetime.fromisoformat(iso_s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        pass
    # Try RFC 2822 (RSS pubDate)
    try:
        dt = parsedate_to_datetime(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return datetime.now(timezone.utc)


def map_status_string(raw: str) -> LifecycleStatus:
    s = (raw or "").strip().lower()
    if any(k in s for k in ("resolved", "completed", "restored", "normal", "ok", "closed", "mitigated and resolved", "已解决", "已恢复")):
        return LifecycleStatus.RESOLVED
    if any(k in s for k in ("monitoring", "verifying", "恢复观察", "监控中")):
        return LifecycleStatus.MONITORING
    if any(k in s for k in ("identified", "mitigating", "in progress", "update", "已定位", "修复中")):
        return LifecycleStatus.IDENTIFIED
    return LifecycleStatus.INVESTIGATING


def infer_severity_from_text(title: str, body: str, default: Severity = Severity.MINOR) -> Severity:
    combined = f"{title} {body}".lower()
    critical_markers = (
        "major outage",
        "complete outage",
        "service outage",
        "global outage",
        "widespread outage",
        "all services",
        "across multiple",
        "critical",
        "unavailable",
        "全面中断",
        "严重故障",
        "大面积故障",
        "无法访问",
        "瘫痪",
        "宕机",
    )
    major_markers = (
        "partial outage",
        "high error rate",
        "elevated error",
        "degraded performance",
        "service disruption",
        "connectivity issues",
        "authentication failure",
        "login failure",
        "500",
        "502",
        "503",
        "性能下降",
        "异常",
        "失败率升高",
        "无法登录",
    )
    if any(m in combined for m in critical_markers):
        return Severity.CRITICAL
    if any(m in combined for m in major_markers):
        return Severity.MAJOR
    return default
