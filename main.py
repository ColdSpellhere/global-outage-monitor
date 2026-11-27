#!/usr/bin/env python3
from __future__ import annotations

import argparse
import asyncio
import logging
from logging.handlers import RotatingFileHandler
import signal
import sys

from sentinel.config_loader import ROOT_DIR, load_app_config, load_providers
from sentinel.engine.state_machine import IncidentStateMachine
from sentinel.runner import MonitorCoordinator
from sentinel.sinks import format_incident_markdown


def setup_logging(log_rel_path: str, verbose: bool = False) -> None:
    log_path = ROOT_DIR / log_rel_path
    log_path.parent.mkdir(parents=True, exist_ok=True)
    level = logging.DEBUG if verbose else logging.INFO
    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")

    root = logging.getLogger()
    root.setLevel(level)
    root.handlers.clear()

    sh = logging.StreamHandler(sys.stdout)
    sh.setFormatter(fmt)
    root.addHandler(sh)

    fh = RotatingFileHandler(log_path, maxBytes=5 * 1024 * 1024, backupCount=5, encoding="utf-8")
    fh.setFormatter(fmt)
    root.addHandler(fh)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)


def cmd_list_providers(args: argparse.Namespace) -> int:
    providers = load_providers()
    if args.category:
        providers = [p for p in providers if p.category == args.category]
    print(f"Total enabled providers: {len(providers)}\n")
    print(f"{'ID':16} {'Category':10} {'Collector':16} {'Route':8} Name")
    print("-" * 80)
    for p in providers:
        print(f"{p.id:16} {p.category:10} {p.collector:16} {p.route:8} {p.name}")
    return 0


async def cmd_check_once(args: argparse.Namespace) -> int:
    cfg = load_app_config()
    if args.proxy is not None:
        cfg.overseas_proxy = args.proxy
    providers = load_providers()
    if args.category:
        providers = [p for p in providers if p.category == args.category]
    if args.provider:
        target_ids = {x.strip() for x in args.provider.split(",")}
        providers = [p for p in providers if p.id in target_ids]

    sm = IncidentStateMachine(
        ROOT_DIR / cfg.db_path,
        progress_cooldown_minutes=cfg.progress_cooldown_minutes,
        progress_stage_change_only=cfg.progress_stage_change_only,
        bootstrap_active_only=cfg.bootstrap_active_only,
    )
    coord = MonitorCoordinator(cfg, providers, sm)
    try:
        report = await coord.run_cycle(dry_run=args.dry_run)
        print("\n" + "=" * 78)
        print(" Global Outage Monitor — 全量巡检诊断报告")
        print("=" * 78)
        print(
            f" 扫描平台总数 : {report.total_providers} 家 | 成功: {report.succeeded_providers} | 异常: {report.failed_providers}"
        )
        print(
            f" 双哨兵网络状态: 国内直连={report.canary_health.domestic_ok} ({report.canary_health.domestic_detail}) | "
            f"海外通道={report.canary_health.proxy_ok} ({report.canary_health.proxy_detail})"
        )
        print(
            f" 三榜实时热搜数: {report.hot_topics_scanned} 条 | 捕获上游原始事件: {report.raw_incidents_found} 条 | "
            f"已静默拦截轻微/维护噪音: {report.filtered_noise_count} 条"
        )
        print(f" 本轮总耗时   : {report.elapsed_seconds:.2f} 秒")
        print("-" * 78)

        failed = [o for o in report.outcomes if not o.ok]
        if failed:
            print(" [采集连接异常平台]:")
            for fo in failed:
                print(f"   - {fo.provider.id:14} ({fo.provider.name}): {fo.error[:90]}")
            print("-" * 78)

        if report.decisions:
            print(f" [命中重大故障事件 ({len(report.decisions)} 起)]:")
            for dec in report.decisions:
                _, body = format_incident_markdown(dec)
                print(body)
                print("-" * 78)
        else:
            print(" [当前状态]: 全球及国内核心监控平台均运行平稳，无活跃重大故障。")
        print("=" * 78 + "\n")
        return 0
    finally:
        await coord.close()
        sm.close()


async def cmd_run_daemon(args: argparse.Namespace) -> int:
    cfg = load_app_config()
    if args.proxy is not None:
        cfg.overseas_proxy = args.proxy
    providers = load_providers()
    sm = IncidentStateMachine(
        ROOT_DIR / cfg.db_path,
        progress_cooldown_minutes=cfg.progress_cooldown_minutes,
        progress_stage_change_only=cfg.progress_stage_change_only,
        bootstrap_active_only=cfg.bootstrap_active_only,
    )
    coord = MonitorCoordinator(cfg, providers, sm)
    stop_event = asyncio.Event()

    def _handle_stop(*_: object) -> None:
        logging.info("Shutdown signal received, stopping Global Outage Monitor...")
        stop_event.set()

    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, _handle_stop)
            except Exception:
                pass

    logging.info(
        "Global Outage Monitor started: monitoring %d providers every %ds (overseas_proxy=%s, webhook=%s)",
        len(providers),
        cfg.interval_seconds,
        cfg.overseas_proxy or "DIRECT",
        "enabled" if cfg.webhook_url else "disabled",
    )
    try:
        while not stop_event.is_set():
            try:
                report = await coord.run_cycle(dry_run=False)
                logging.info(
                    "Cycle complete in %.2fs | ok=%d/%d | hot_topics=%d | raw=%d | filtered=%d | events=%d",
                    report.elapsed_seconds,
                    report.succeeded_providers,
                    report.total_providers,
                    report.hot_topics_scanned,
                    report.raw_incidents_found,
                    report.filtered_noise_count,
                    len(report.decisions),
                )
            except Exception as exc:
                logging.exception("Unexpected cycle error (daemon continues): %s", exc)

            try:
                await asyncio.wait_for(stop_event.wait(), timeout=cfg.interval_seconds)
            except asyncio.TimeoutError:
                pass
        return 0
    finally:
        await coord.close()
        sm.close()


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8")
        except Exception:
            pass

    parser = argparse.ArgumentParser(description="Global Outage Monitor - Deterministic 24/7 Major Outage Monitor")
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable debug logs")
    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run", help="Start 24/7 continuous outage monitoring daemon")
    p_run.add_argument("--proxy", default=None, help="Override overseas_proxy, e.g. http://127.0.0.1:7890")
    p_run.set_defaults(is_async=True, handler=cmd_run_daemon)

    p_once = sub.add_parser("check-once", help="Run a single full scan across all providers")
    p_once.add_argument("--dry-run", action="store_true", help="Preview without mutating DB or firing webhooks")
    p_once.add_argument("--proxy", default=None, help="Override overseas_proxy, e.g. http://127.0.0.1:7890")
    p_once.add_argument("--category", choices=["cloud", "ai", "dev", "saas", "consumer"], help="Filter by category")
    p_once.add_argument("--provider", help="Comma-separated provider IDs, e.g. github,aws,deepseek,douyin")
    p_once.set_defaults(is_async=True, handler=cmd_check_once)

    p_list = sub.add_parser("list-providers", help="List all configured providers")
    p_list.add_argument("--category", choices=["cloud", "ai", "dev", "saas", "consumer"], help="Filter by category")
    p_list.set_defaults(is_async=False, handler=cmd_list_providers)

    args = parser.parse_args()
    cfg = load_app_config()
    setup_logging(cfg.log_path, verbose=args.verbose)

    if args.is_async:
        return asyncio.run(args.handler(args))
    return args.handler(args)


if __name__ == "__main__":
    raise SystemExit(main())
