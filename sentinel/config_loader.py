from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
import yaml

from sentinel.models import ProviderConfig

ROOT_DIR = Path(__file__).resolve().parent.parent


@dataclass
class AppConfig:
    overseas_proxy: str = ""
    request_timeout_seconds: float = 12.0
    max_concurrency: int = 20

    interval_seconds: int = 75
    progress_cooldown_minutes: int = 60
    progress_stage_change_only: bool = True
    bootstrap_active_only: bool = True
    probe_failure_threshold: int = 5
    enable_standalone_probe_alerts: bool = False
    alert_rubric_threshold: int = 80
    shadow_mode: bool = False

    console_enabled: bool = True
    console_format: str = "markdown"  # markdown | json
    jsonl_path: str = "data/events.jsonl"
    webhook_url: str = ""
    webhook_timeout_seconds: float = 10.0

    db_path: str = "data/monitor.db"
    log_path: str = "logs/monitor.log"
    shadow_audit_path: str = "data/shadow_audit.jsonl"


def load_app_config(config_path: Path | None = None) -> AppConfig:
    cfg_file = config_path or (ROOT_DIR / "config" / "config.yaml")
    if not cfg_file.exists():
        cfg_file = ROOT_DIR / "config" / "config.example.yaml"

    raw = yaml.safe_load(cfg_file.read_text(encoding="utf-8")) or {}
    net = raw.get("network", {}) or {}
    poll = raw.get("polling", {}) or {}
    out = raw.get("output", {}) or {}
    st = raw.get("storage", {}) or {}

    return AppConfig(
        overseas_proxy=os.environ.get("OUTAGE_PROXY", str(net.get("overseas_proxy", ""))).strip(),
        request_timeout_seconds=float(net.get("request_timeout_seconds", 12.0)),
        max_concurrency=int(net.get("max_concurrency", 20)),
        interval_seconds=int(poll.get("interval_seconds", 75)),
        progress_cooldown_minutes=int(poll.get("progress_cooldown_minutes", 60)),
        progress_stage_change_only=bool(poll.get("progress_stage_change_only", True)),
        bootstrap_active_only=bool(poll.get("bootstrap_active_only", True)),
        probe_failure_threshold=int(poll.get("probe_failure_threshold", 5)),
        enable_standalone_probe_alerts=bool(poll.get("enable_standalone_probe_alerts", False)),
        alert_rubric_threshold=int(poll.get("alert_rubric_threshold", 80)),
        shadow_mode=bool(poll.get("shadow_mode", False)),
        console_enabled=bool(out.get("console_enabled", True)),
        console_format=str(out.get("console_format", "markdown")),
        jsonl_path=str(out.get("jsonl_path", "data/events.jsonl")).strip(),
        webhook_url=os.environ.get("OUTAGE_WEBHOOK_URL", str(out.get("webhook_url", ""))).strip(),
        webhook_timeout_seconds=float(out.get("webhook_timeout_seconds", 10.0)),
        db_path=str(st.get("db_path", "data/monitor.db")),
        log_path=str(st.get("log_path", "logs/monitor.log")),
        shadow_audit_path=str(st.get("shadow_audit_path", "data/shadow_audit.jsonl")),
    )


def load_providers(providers_path: Path | None = None) -> list[ProviderConfig]:
    p_file = providers_path or (ROOT_DIR / "config" / "providers.yaml")
    raw = yaml.safe_load(p_file.read_text(encoding="utf-8")) or {}
    items = raw.get("providers", []) or []
    result: list[ProviderConfig] = []
    for item in items:
        p = ProviderConfig(
            id=str(item["id"]),
            name=str(item["name"]),
            category=str(item["category"]),
            collector=str(item["collector"]),
            route=str(item.get("route", "proxy")),
            enabled=bool(item.get("enabled", True)),
            url=str(item.get("url", "")),
            secondary_url=str(item.get("secondary_url", "")),
            portal_url=str(item.get("portal_url", "")),
            probe_urls=list(item.get("probe_urls", []) or []),
            hot_aliases=list(item.get("hot_aliases", []) or []),
            core_keywords=[str(k).lower() for k in (item.get("core_keywords", []) or [])],
            ignore_keywords=[str(k).lower() for k in (item.get("ignore_keywords", []) or [])],
            min_severity=str(item.get("min_severity", "major")),
        )
        if p.enabled:
            result.append(p)
    return result
