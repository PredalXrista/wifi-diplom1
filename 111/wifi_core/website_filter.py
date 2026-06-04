from __future__ import annotations

"""
Safe website filtering module for parental-control scenarios.

The module intentionally avoids traffic interception, DNS spoofing, ARP spoofing,
packet injection, browser manipulation, or any technique that would interfere
with devices outside of the owner's router/controller.

Real enforcement can happen only through:
1) an official local router/controller API configured by the network owner; or
2) manual import of exported DNS/router policy files into the owner's router,
   Pi-hole, AdGuard Home, dnsmasq, or similar administration tool.

Dry-run is expected by default in the UI.
"""

import ipaddress
import json
import re
import socket
import sqlite3
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Optional
from urllib.parse import urljoin, urlparse

import pandas as pd
import requests

from .safe_device_admin import normalize_mac

SAFETY_NOTICE = (
    "Безопасная фильтрация сайтов: приложение не перехватывает трафик, не подменяет DNS, "
    "не выполняет MITM и не вмешивается в работу чужих устройств. Реальное применение правил "
    "возможно только через официальный локальный API роутера/контроллера или ручной импорт "
    "правил в ваш собственный DNS/роутер."
)

DOMAIN_RE = re.compile(
    r"^(?:\*\.)?(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}\.?$"
)

ALLOWED_ACTIONS = {"block", "unblock", "sync"}


@dataclass
class RouterSiteFilterConfig:
    base_url: str = ""
    token: str = ""
    username: str = ""
    password: str = ""
    block_path: str = "/api/parental-control/sites/block"
    unblock_path: str = "/api/parental-control/sites/unblock"
    sync_path: str = "/api/parental-control/sites/sync"
    timeout: int = 10
    dry_run: bool = True


def now_iso() -> str:
    return datetime.now().replace(microsecond=0).isoformat()


def _connect(db_path: str | Path) -> sqlite3.Connection:
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def normalize_domain(value: str) -> str:
    """Normalize user-entered URL/domain into a domain pattern.

    Accepted examples:
    - youtube.com
    - www.youtube.com
    - *.youtube.com
    - https://youtube.com/watch?v=...
    """
    raw = (value or "").strip().lower()
    if not raw:
        return ""

    if "://" in raw:
        parsed = urlparse(raw)
        raw = parsed.hostname or ""
    else:
        raw = raw.split("/", 1)[0]

    raw = raw.strip().strip(".")
    if raw.startswith("www."):
        raw = raw[4:]

    if raw.startswith("*."):
        candidate = "*." + raw[2:].strip(".")
    else:
        candidate = raw

    if not DOMAIN_RE.match(candidate):
        raise ValueError(
            "Некорректный домен. Пример: youtube.com, tiktok.com или *.example.com"
        )

    return candidate


def init_site_filter_db(db_path: str | Path) -> None:
    with _connect(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS site_filter_rules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                mac TEXT NOT NULL,
                domain TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                schedule_start TEXT,
                schedule_end TEXT,
                days TEXT,
                notes TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                UNIQUE(mac, domain)
            );

            CREATE INDEX IF NOT EXISTS idx_site_filter_rules_mac
                ON site_filter_rules(mac);
            CREATE INDEX IF NOT EXISTS idx_site_filter_rules_domain
                ON site_filter_rules(domain);

            CREATE TABLE IF NOT EXISTS site_filter_actions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                mac TEXT NOT NULL,
                domain TEXT,
                action TEXT NOT NULL,
                requested_by TEXT,
                dry_run INTEGER NOT NULL DEFAULT 1,
                status TEXT NOT NULL,
                message TEXT NOT NULL,
                http_status INTEGER
            );

            CREATE INDEX IF NOT EXISTS idx_site_filter_actions_timestamp
                ON site_filter_actions(timestamp);
            CREATE INDEX IF NOT EXISTS idx_site_filter_actions_mac
                ON site_filter_actions(mac);
            """
        )
        conn.commit()


def upsert_site_rule(
    db_path: str | Path,
    mac: str,
    domain: str,
    enabled: bool = True,
    schedule_start: str = "",
    schedule_end: str = "",
    days: str = "",
    notes: str = "",
) -> int:
    mac = normalize_mac(mac)
    if not mac:
        raise ValueError("Некорректный MAC-адрес")

    domain = normalize_domain(domain)
    if not domain:
        raise ValueError("Укажите домен сайта")

    init_site_filter_db(db_path)
    with _connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO site_filter_rules(
                mac, domain, enabled, schedule_start, schedule_end, days, notes, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(mac, domain) DO UPDATE SET
                enabled = excluded.enabled,
                schedule_start = excluded.schedule_start,
                schedule_end = excluded.schedule_end,
                days = excluded.days,
                notes = excluded.notes,
                updated_at = excluded.updated_at
            """,
            (
                mac,
                domain,
                1 if enabled else 0,
                schedule_start.strip(),
                schedule_end.strip(),
                days.strip(),
                notes.strip(),
                now_iso(),
                now_iso(),
            ),
        )
        row = conn.execute(
            "SELECT id FROM site_filter_rules WHERE mac = ? AND domain = ?",
            (mac, domain),
        ).fetchone()
        conn.commit()
        return int(row["id"])


def delete_site_rule(db_path: str | Path, rule_id: int) -> None:
    init_site_filter_db(db_path)
    with _connect(db_path) as conn:
        conn.execute("DELETE FROM site_filter_rules WHERE id = ?", (int(rule_id),))
        conn.commit()


def fetch_site_rules(db_path: str | Path, mac: str = "") -> pd.DataFrame:
    init_site_filter_db(db_path)
    with _connect(db_path) as conn:
        if mac:
            return pd.read_sql_query(
                """
                SELECT id, mac, domain, enabled, schedule_start, schedule_end, days, notes, created_at, updated_at
                FROM site_filter_rules
                WHERE mac = ?
                ORDER BY enabled DESC, domain ASC
                """,
                conn,
                params=[normalize_mac(mac)],
            )
        return pd.read_sql_query(
            """
            SELECT id, mac, domain, enabled, schedule_start, schedule_end, days, notes, created_at, updated_at
            FROM site_filter_rules
            ORDER BY mac ASC, enabled DESC, domain ASC
            """,
            conn,
        )


def fetch_site_filter_audit(db_path: str | Path, limit: int = 200) -> pd.DataFrame:
    init_site_filter_db(db_path)
    with _connect(db_path) as conn:
        return pd.read_sql_query(
            """
            SELECT timestamp, mac, domain, action, requested_by, dry_run, status, message, http_status
            FROM site_filter_actions
            ORDER BY id DESC
            LIMIT ?
            """,
            conn,
            params=[int(limit)],
        )


def log_site_filter_action(
    db_path: str | Path,
    mac: str,
    domain: str,
    action: str,
    requested_by: str,
    dry_run: bool,
    status: str,
    message: str,
    http_status: Optional[int] = None,
) -> None:
    init_site_filter_db(db_path)
    with _connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO site_filter_actions(
                timestamp, mac, domain, action, requested_by, dry_run, status, message, http_status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                now_iso(),
                normalize_mac(mac),
                domain,
                action,
                requested_by,
                1 if dry_run else 0,
                status,
                message,
                http_status,
            ),
        )
        conn.commit()


def _is_private_or_local_url(base_url: str) -> tuple[bool, str]:
    parsed = urlparse(base_url)
    if parsed.scheme not in {"http", "https"}:
        return False, "URL роутера должен начинаться с http:// или https://"
    if not parsed.hostname:
        return False, "В URL роутера не найден host"

    host = parsed.hostname.strip().lower()
    if host in {"localhost", "router.local"} or host.endswith(".local") or host.endswith(".lan"):
        return True, ""

    try:
        ip = ipaddress.ip_address(host)
        return (ip.is_private or ip.is_loopback or ip.is_link_local), "URL должен указывать на локальный/private адрес роутера"
    except ValueError:
        pass

    try:
        resolved = socket.gethostbyname(host)
        ip = ipaddress.ip_address(resolved)
        if ip.is_private or ip.is_loopback or ip.is_link_local:
            return True, ""
        return False, f"Домен {host} резолвится во внешний IP {resolved}; для безопасности разрешены только локальные адреса роутера"
    except Exception as exc:
        return False, f"Не удалось проверить адрес роутера {host}: {exc}"


def _build_url(config: RouterSiteFilterConfig, action: str) -> str:
    if action == "block":
        path = config.block_path
    elif action == "unblock":
        path = config.unblock_path
    else:
        path = config.sync_path
    return urljoin(config.base_url.rstrip("/") + "/", path.lstrip("/"))


def _post_router_site_action(
    config: RouterSiteFilterConfig,
    mac: str,
    domain: str,
    action: str,
) -> tuple[str, str, Optional[int]]:
    ok, reason = _is_private_or_local_url(config.base_url)
    if not ok:
        return "blocked", reason, None

    url = _build_url(config, action)
    parsed_base = urlparse(config.base_url)
    parsed_action = urlparse(url)
    if parsed_base.hostname != parsed_action.hostname:
        return "blocked", "Endpoint должен находиться на том же host, что и base URL роутера", None

    headers = {"Accept": "application/json", "Content-Type": "application/json"}
    if config.token:
        headers["Authorization"] = f"Bearer {config.token}"
    auth = (config.username, config.password) if config.username or config.password else None

    payload = {
        "mac": normalize_mac(mac),
        "domain": domain,
        "action": action,
        "source": "wifi-monitor-parental-site-filter",
    }

    try:
        response = requests.post(url, headers=headers, auth=auth, data=json.dumps(payload), timeout=config.timeout)
        if 200 <= response.status_code < 300:
            return "success", f"Роутер принял действие {action} для {mac}: {domain}", response.status_code
        return "error", f"Роутер вернул HTTP {response.status_code}: {response.text[:300]}", response.status_code
    except Exception as exc:
        return "error", f"Ошибка запроса к API роутера: {exc}", None


def _device_is_manageable_child(db_path: str | Path, mac: str) -> tuple[bool, str]:
    init_site_filter_db(db_path)
    mac = normalize_mac(mac)
    with _connect(db_path) as conn:
        row = conn.execute(
            """
            SELECT role, managed, is_main_device
            FROM device_parental_profile
            WHERE mac = ?
            """,
            (mac,),
        ).fetchone()

    if row is None:
        return False, "Сначала создайте профиль родительского контроля для этого устройства"
    if int(row["is_main_device"] or 0) == 1 or row["role"] == "admin":
        return False, "Главное/родительское устройство защищено от фильтрации"
    if row["role"] != "child" or int(row["managed"] or 0) != 1:
        return False, "Фильтр можно применять только к устройству с ролью 'child' и флагом 'управляемое'"
    return True, ""


def apply_site_filter_action(
    db_path: str | Path,
    mac: str,
    domain: str,
    action: str,
    requested_by: str,
    config: RouterSiteFilterConfig,
) -> tuple[bool, str]:
    mac = normalize_mac(mac)
    if action not in ALLOWED_ACTIONS:
        return False, f"Недопустимое действие: {action}"

    try:
        domain = normalize_domain(domain)
    except ValueError as exc:
        return False, str(exc)

    ok, reason = _device_is_manageable_child(db_path, mac)
    if not ok:
        log_site_filter_action(db_path, mac, domain, action, requested_by, config.dry_run, "blocked", reason)
        return False, reason

    if config.dry_run:
        msg = f"DRY-RUN: действие {action} для {mac} и домена {domain} только записано в журнал"
        log_site_filter_action(db_path, mac, domain, action, requested_by, True, "dry_run", msg)
        return True, msg

    status, message, http_status = _post_router_site_action(config, mac, domain, action)
    log_site_filter_action(db_path, mac, domain, action, requested_by, False, status, message, http_status)
    return status == "success", message


def _domain_for_dnsmasq(domain: str) -> str:
    return domain[2:] if domain.startswith("*.") else domain


def export_dnsmasq_rules(rules: pd.DataFrame) -> str:
    enabled = rules[rules["enabled"].astype(int) == 1] if not rules.empty else rules
    domains = sorted({_domain_for_dnsmasq(str(row["domain"])) for _, row in enabled.iterrows()})
    lines = [
        "# Generated by Wi-Fi Monitor parental site filter",
        "# Manual import only. Review before applying to your router/DNS.",
        "# These dnsmasq rules are global. Per-device enforcement requires router/DNS group support.",
    ]
    for domain in domains:
        lines.append(f"address=/{domain}/0.0.0.0")
        lines.append(f"address=/{domain}/::")
    return "\n".join(lines) + "\n"


def export_hosts_rules(rules: pd.DataFrame) -> str:
    enabled = rules[rules["enabled"].astype(int) == 1] if not rules.empty else rules
    domains = sorted({_domain_for_dnsmasq(str(row["domain"])) for _, row in enabled.iterrows()})
    lines = [
        "# Generated by Wi-Fi Monitor parental site filter",
        "# Manual use only on devices you own. Hosts files do not support wildcard subdomains reliably.",
    ]
    for domain in domains:
        lines.append(f"0.0.0.0 {domain}")
        lines.append(f":: {domain}")
    return "\n".join(lines) + "\n"


def export_router_policy_json(rules: pd.DataFrame) -> str:
    policies: list[dict[str, object]] = []
    if not rules.empty:
        for _, row in rules.iterrows():
            if int(row.get("enabled", 0) or 0) != 1:
                continue
            policies.append(
                {
                    "mac": str(row["mac"]),
                    "domain": str(row["domain"]),
                    "schedule_start": str(row.get("schedule_start") or ""),
                    "schedule_end": str(row.get("schedule_end") or ""),
                    "days": str(row.get("days") or ""),
                    "action": "block",
                }
            )
    return json.dumps(
        {
            "source": "wifi-monitor-parental-site-filter",
            "generated_at": now_iso(),
            "policies": policies,
        },
        ensure_ascii=False,
        indent=2,
    )


def site_filter_recommendations() -> list[str]:
    return [
        "Для надежного ограничения сайтов лучше использовать официальный родительский контроль роутера, Pi-hole, AdGuard Home или DNS-фильтр с группами устройств.",
        "Обычный ноутбук не может гарантированно заблокировать сайты на телефоне ребенка без участия роутера или настройки DNS на этом телефоне.",
        "Добавляйте домены в виде example.com; поддомены обычно блокируются на уровне DNS, если это поддерживает роутер/DNS.",
        "Для YouTube Shorts отдельного домена обычно недостаточно: это часть youtube.com, поэтому DNS-фильтр может заблокировать весь YouTube, а не только Shorts.",
        "Оставляйте DRY-RUN включенным, пока не проверите, что endpoint роутера действительно поддерживает блокировку сайтов.",
        "Некоторые приложения используют DNS-over-HTTPS или собственные домены CDN; для строгого родительского контроля лучше применять встроенные средства роутера/операционной системы.",
    ]
