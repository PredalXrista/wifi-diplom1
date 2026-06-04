#!/usr/bin/env python3
from __future__ import annotations

import argparse
import time
from pathlib import Path

from wifi_core.collector import collect_sample
from wifi_core.database import fetch_measurements, init_db
from wifi_core.reports import make_full_report


def cmd_once(args: argparse.Namespace) -> None:
    init_db(args.db)
    measurement = collect_sample(
        db_path=args.db,
        skip_speed_check=args.skip_speed_check,
        skip_upload=args.skip_upload,
        yandex_timeout=args.yandex_timeout,
        yandex_headless=not args.yandex_visible,
        yandex_url=args.yandex_url,
        router_mode=args.router_mode,
        router_url=args.router_url,
        router_token=args.router_token,
        router_username=args.router_username,
        router_password=args.router_password,
        thresholds={
            "alert_on_disconnect": True,
            "min_download_mbps": args.min_download,
            "min_upload_mbps": args.min_upload,
            "max_ping_ms": args.max_ping,
            "min_signal_percent": args.min_signal,
        },
        notify_desktop=args.notify,
    )
    print(measurement)


def cmd_monitor(args: argparse.Namespace) -> None:
    init_db(args.db)
    interval_seconds = max(10, int(args.interval * 60))
    duration_seconds = int(args.hours * 3600) if args.hours else 0
    started = time.time()
    print(f"Monitoring started: db={args.db}, interval={args.interval} min, hours={args.hours}")
    while True:
        if duration_seconds and time.time() - started >= duration_seconds:
            print("Monitoring finished by duration")
            break
        measurement = collect_sample(
            db_path=args.db,
            skip_speed_check=args.skip_speed_check,
            skip_upload=args.skip_upload,
            yandex_timeout=args.yandex_timeout,
            yandex_headless=not args.yandex_visible,
            yandex_url=args.yandex_url,
            router_mode=args.router_mode,
            router_url=args.router_url,
            router_token=args.router_token,
            router_username=args.router_username,
            router_password=args.router_password,
            thresholds={
                "alert_on_disconnect": True,
                "min_download_mbps": args.min_download,
                "min_upload_mbps": args.min_upload,
                "max_ping_ms": args.max_ping,
                "min_signal_percent": args.min_signal,
            },
            notify_desktop=args.notify,
        )
        print(f"{measurement.timestamp}: connected={measurement.connected}, download={measurement.download_mbps}, upload={measurement.upload_mbps}, ping={measurement.ping_ms}, errors={measurement.errors}")
        time.sleep(interval_seconds)


def cmd_report(args: argparse.Namespace) -> None:
    paths = make_full_report(args.db, args.out, since_hours=args.since_hours)
    for name, path in paths.items():
        print(f"{name}: {path}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Wi-Fi Monitor CLI")
    p.add_argument("--db", default="data/wifi_monitor.db", help="SQLite database path")
    sub = p.add_subparsers(dest="cmd", required=True)

    def add_common(s: argparse.ArgumentParser) -> None:
        s.add_argument("--skip-speed-check", dest="skip_speed_check", action="store_true", help="Не запускать проверку скорости через Яндекс Интернетометр")
        s.add_argument("--skip-upload", action="store_true", help="Оставлено для совместимости; Яндекс Интернетометр запускает полный тест")
        s.add_argument("--yandex-url", default="https://yandex.com/internet", help="URL Яндекс Интернетометра")
        s.add_argument("--yandex-timeout", type=int, default=240, help="Timeout Интернетометра, секунд")
        s.add_argument("--yandex-visible", action="store_true", help="Показать окно Chromium во время теста")
        s.add_argument("--router-mode", default="disabled", choices=["disabled", "arp", "http-json"])
        s.add_argument("--router-url", default="")
        s.add_argument("--router-token", default="")
        s.add_argument("--router-username", default="")
        s.add_argument("--router-password", default="")
        s.add_argument("--min-download", type=float, default=10.0)
        s.add_argument("--min-upload", type=float, default=3.0)
        s.add_argument("--max-ping", type=float, default=100.0)
        s.add_argument("--min-signal", type=float, default=45.0)
        s.add_argument("--notify", action="store_true")

    once = sub.add_parser("once", help="Collect one measurement")
    add_common(once)
    once.set_defaults(func=cmd_once)

    monitor = sub.add_parser("monitor", help="Collect measurements periodically")
    add_common(monitor)
    monitor.add_argument("--interval", type=float, default=10.0, help="Interval in minutes")
    monitor.add_argument("--hours", type=float, default=24.0, help="Duration in hours; 0 means endless")
    monitor.set_defaults(func=cmd_monitor)

    report = sub.add_parser("report", help="Generate PDF/HTML/JSON/CSV report")
    report.add_argument("--out", default="report")
    report.add_argument("--since-hours", type=float, default=None)
    report.set_defaults(func=cmd_report)
    return p


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
