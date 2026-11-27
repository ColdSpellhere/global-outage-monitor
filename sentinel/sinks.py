from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from sentinel.config_loader import ROOT_DIR
from sentinel.models import AlertAction, DispatchDecision, NormalizedIncident
from sentinel.net import SplitHttpClient

logger = logging.getLogger("sentinel.sinks")

CST_TZ = timezone(timedelta(hours=8))


def format_local_time(dt: datetime | None) -> str:
    if dt is None:
        dt = datetime.now(timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(CST_TZ).strftime("%Y-%m-%d %H:%M:%S UTC+8")


def format_duration_zh(seconds: int | None) -> str:
    if seconds is None or seconds < 0:
        return "统计中"
    if seconds < 60:
        return f"{seconds}秒"
    mins, secs = divmod(seconds, 60)
    hours, mins = divmod(mins, 60)
    days, hours = divmod(hours, 24)
    parts: list[str] = []
    if days:
        parts.append(f"{days}天")
    if hours:
        parts.append(f"{hours}小时")
    if mins:
        parts.append(f"{mins}分")
    if not parts and secs:
        parts.append(f"{secs}秒")
    return "".join(parts)


def _format_links(inc: NormalizedIncident) -> str:
    status_u = (inc.status_url or "").strip()
    portal_u = (inc.portal_url or "").strip()
    if status_u and portal_u and status_u.rstrip("/") != portal_u.rstrip("/"):
        return f"[事件追踪直达]({status_u}) ｜ [官方状态看板]({portal_u})"
    target = status_u or portal_u
    return f"[官方状态看板]({target})" if target else "N/A"


def _format_blockquote(raw_text: str) -> str:
    text = (raw_text or "").strip()
    if not text:
        return "> （暂无详细说明文本）"
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    quoted = "\n".join(f"> {ln}" for ln in lines[:8])
    if len(lines) > 8:
        quoted += "\n> ..."
    return quoted


def format_incident_markdown(decision: DispatchDecision) -> tuple[str, str]:
    inc = decision.incident
    comps = "、".join(f"`{c}`" for c in inc.affected_components[:8]) if inc.affected_components else f"`{inc.provider_name}`"
    regions = "、".join(f"`{r}`" for r in inc.affected_regions[:6]) if inc.affected_regions else "`Global`"
    links_md = _format_links(inc)
    advisory_block = _format_blockquote(inc.raw_message)

    if decision.action == AlertAction.OUTBREAK:
        title = f"🌐 [外部服务故障快讯] {inc.provider_name} 发生{inc.severity.label_zh} ({inc.severity.value.upper()})"
        extra_lines = ""
        corr = inc.extra_meta.get("correlated_downstream") or []
        if corr:
            names = "、".join(str(c.get("provider_name", "")) for c in corr if c.get("provider_name"))
            if names:
                extra_lines += f"- **同期关联受波及服务**：{names}\n"
        ext_sig = str(inc.extra_meta.get("external_signals") or "").strip()
        if ext_sig:
            extra_lines += f"- **外部独立观测佐证**：{ext_sig}\n"
        body = (
            f"### {title}\n"
            f"- **事件标题**：{inc.raw_title}\n"
            f"- **当前阶段**：{inc.status.zh_label}\n"
            f"- **影响级别**：`{inc.severity.value.upper()}`（上游标识：`{inc.raw_severity_label}`）\n"
            f"- **波及范围**：{comps}（区域：{regions}）\n"
            f"- **发生时间**：`{format_local_time(inc.started_at)}`\n"
            f"{extra_lines}"
            f"- **状态看板**：{links_md}\n"
            f"- **官方状态通报原文**：\n{advisory_block}"
        )
        return title, body

    if decision.action == AlertAction.ESCALATED:
        prev_sev = decision.previous_severity.value.upper() if decision.previous_severity else "MAJOR"
        title = f"🌐 [外部故障等级上调] {inc.provider_name} — {prev_sev} ➔ {inc.severity.value.upper()}"
        body = (
            f"### {title}\n"
            f"- **事件标题**：{inc.raw_title}\n"
            f"- **当前阶段**：{inc.status.zh_label}\n"
            f"- **波及范围**：{comps}（区域：{regions}）\n"
            f"- **更新时间**：`{format_local_time(inc.updated_at)}`\n"
            f"- **状态看板**：{links_md}\n"
            f"- **官方最新通报原文**：\n{advisory_block}"
        )
        return title, body

    if decision.action == AlertAction.PROGRESS:
        prev_st = decision.previous_status.value if decision.previous_status else "investigating"
        dur_str = format_duration_zh(decision.duration_seconds)
        stage_desc = (
            f"`{prev_st}` ➔ `{inc.status.value}`"
            if prev_st != inc.status.value
            else f"`{inc.status.value}`（通报更新）"
        )
        title = f"🌐 [外部故障进展同步] {inc.provider_name} — {inc.status.value.capitalize()}"
        body = (
            f"### {title}\n"
            f"- **事件标题**：{inc.raw_title}\n"
            f"- **状态流转**：{stage_desc}（已持续 `{dur_str}`）\n"
            f"- **更新时间**：`{format_local_time(inc.updated_at)}`\n"
            f"- **状态看板**：{links_md}\n"
            f"- **官方最新通报原文**：\n{advisory_block}"
        )
        return title, body

    if decision.action == AlertAction.RESOLVED:
        dur_str = format_duration_zh(decision.duration_seconds)
        title = f"🌐 [外部故障恢复同步] {inc.provider_name} — 服务已恢复正常"
        body = (
            f"### {title}\n"
            f"- **事件标题**：{inc.raw_title}\n"
            f"- **恢复时间**：`{format_local_time(inc.resolved_at or inc.updated_at)}`\n"
            f"- **故障总历时**：`{dur_str}`\n"
            f"- **状态看板**：{links_md}\n"
            f"- **官方恢复通报原文**：\n{advisory_block}"
        )
        return title, body

    return "", ""


def build_event_payload(decision: DispatchDecision) -> dict[str, Any]:
    title, markdown = format_incident_markdown(decision)
    return {
        "event_type": decision.action.value,
        "emitted_at": datetime.now(timezone.utc).isoformat(),
        "title": title,
        "markdown": markdown,
        "previous_status": decision.previous_status.value if decision.previous_status else None,
        "previous_severity": decision.previous_severity.value if decision.previous_severity else None,
        "duration_seconds": decision.duration_seconds,
        "incident": decision.incident.to_dict(),
    }


class EventDispatcher:
    """Pluggable event output layer: Console (Markdown/JSON), JSONL file, and optional generic HTTP Webhook."""

    def __init__(
        self,
        console_enabled: bool = True,
        console_format: str = "markdown",
        jsonl_path: str = "",
        webhook_url: str = "",
        webhook_timeout_seconds: float = 10.0,
    ) -> None:
        self.console_enabled = console_enabled
        self.console_format = console_format
        self.jsonl_path = jsonl_path.strip()
        self.webhook_url = webhook_url.strip()
        self.webhook_timeout_seconds = webhook_timeout_seconds

    async def emit(self, decision: DispatchDecision, http: SplitHttpClient | None = None) -> None:
        payload = build_event_payload(decision)

        if self.console_enabled:
            if self.console_format == "json":
                print(json.dumps(payload, ensure_ascii=False))
            else:
                print("\n" + payload["markdown"] + "\n")

        if self.jsonl_path:
            out_path = Path(self.jsonl_path)
            if not out_path.is_absolute():
                out_path = ROOT_DIR / out_path
            out_path.parent.mkdir(parents=True, exist_ok=True)
            with out_path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(payload, ensure_ascii=False) + "\n")

        if self.webhook_url and http is not None:
            try:
                client = http.client_for("direct")
                resp = await client.post(
                    self.webhook_url,
                    json=payload,
                    timeout=self.webhook_timeout_seconds,
                )
                if resp.status_code >= 400:
                    logger.warning("Webhook %s returned HTTP %s", self.webhook_url, resp.status_code)
            except Exception as exc:
                logger.warning("Webhook dispatch failed (%s): %s", self.webhook_url, exc)
