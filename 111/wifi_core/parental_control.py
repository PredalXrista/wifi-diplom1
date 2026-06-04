from __future__ import annotations

"""
Safe parental-control administration module.

This module does NOT perform Wi-Fi deauthentication, ARP spoofing, packet
injection, scanning attacks, or any other network-level interference.

It can:
- mark devices as admin/child/guest/unknown;
- protect the admin device from control actions;
- keep an audit log;
- optionally call an official router/controller HTTP API chosen by the owner
  of the network.

All real pause/resume actions are routed only through a configured private
router/controller URL. Dry-run mode is enabled by default in the UI.
"""

import ipaddress
import json
import socket
import sqlite3
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urljoin, urlparse

import pandas as pd
import requests

from .safe_device_admin import normalize_mac

ALLOWED_ACTIONS = {"pause", "resume"}
ROLE_OPTIONS = {"unknown", "admin", "child", "guest"}

SAFETY_NOTICE = (
    "Безопасный родительский контроль: приложение не выполняет deauth, ARP-атаки, "
    "подмену трафика или взлом устройств. Реальное ограничение доступа выполняется "
    "только через официальный API вашего роутера/контроллера при наличии прав администратора."
)


@dataclass
class RouterControlConfig:
    base_url: str = ""
    token: str = ""
    username: str = ""
    password: str = ""
    pause_path: str = "/api/parental-control/pause"
    resume_path: str = "/api/parental-control/resume"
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


def init_parental_control_db(db_path: str | Path) -> None:
    with _connect(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS device_parental_profile (
                mac TEXT PRIMARY KEY,
                role TEXT NOT NULL DEFAULT 'unknown',
                managed INTEGER NOT NULL DEFAULT 0,
                is_main_device INTEGER NOT NULL DEFAULT 0,
                bedtime_start TEXT,
                bedtime_end TEXT,
                daily_limit_minutes INTEGER,
                notes TEXT,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS device_control_actions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                mac TEXT NOT NULL,
                action TEXT NOT NULL,
                requested_by TEXT,
                dry_run INTEGER NOT NULL DEFAULT 1,
                duration_minutes INTEGER,
                status TEXT NOT NULL,
                message TEXT NOT NULL,
                http_status INTEGER
            );

            CREATE INDEX IF NOT EXISTS idx_device_control_actions_timestamp
                ON device_control_actions(timestamp);
            CREATE INDEX IF NOT EXISTS idx_device_control_actions_mac
                ON device_control_actions(mac);
            """
        )
        conn.commit()


def log_parental_action(
    db_path: str | Path,
    mac: str,
    action: str,
    requested_by: str,
    dry_run: bool,
    duration_minutes: Optional[int],
    status: str,
    message: str,
    http_status: Optional[int] = None,
) -> None:
    init_parental_control_db(db_path)
    with _connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO device_control_actions(
                timestamp, mac, action, requested_by, dry_run, duration_minutes, status, message, http_status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                now_iso(),
                normalize_mac(mac),
                action,
                requested_by,
                1 if dry_run else 0,
                duration_minutes,
                status,
                message,
                http_status,
            ),
        )
        conn.commit()


def upsert_parental_profile(
    db_path: str | Path,
    mac: str,
    role: str = "unknown",
    managed: bool = False,
    is_main_device: bool = False,
    bedtime_start: str = "",
    bedtime_end: str = "",
    daily_limit_minutes: Optional[int] = None,
    notes: str = "",
) -> None:
    mac = normalize_mac(mac)
    if not mac:
        raise ValueError("Некорректный MAC-адрес")
    if role not in ROLE_OPTIONS:
        raise ValueError(f"Недопустимая роль: {role}")

    init_parental_control_db(db_path)
    with _connect(db_path) as conn:
        if is_main_device:
            # Only one admin/main device at a time. This prevents accidental control of the owner's device.
            conn.execute("UPDATE device_parental_profile SET is_main_device = 0 WHERE is_main_device = 1")
        conn.execute(
            """
            INSERT INTO device_parental_profile(
                mac, role, managed, is_main_device, bedtime_start, bedtime_end,
                daily_limit_minutes, notes, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(mac) DO UPDATE SET
                role = excluded.role,
                managed = excluded.managed,
                is_main_device = excluded.is_main_device,
                bedtime_start = excluded.bedtime_start,
                bedtime_end = excluded.bedtime_end,
                daily_limit_minutes = excluded.daily_limit_minutes,
                notes = excluded.notes,
                updated_at = excluded.updated_at
            """,
            (
                mac,
                role,
                1 if managed else 0,
                1 if is_main_device else 0,
                bedtime_start.strip(),
                bedtime_end.strip(),
                daily_limit_minutes if daily_limit_minutes is not None else None,
                notes.strip(),
                now_iso(),
            ),
        )
        conn.commit()


def fetch_parental_devices(db_path: str | Path) -> pd.DataFrame:
    """Return inventory plus parental-control profile fields."""
    init_parental_control_db(db_path)
    with _connect(db_path) as conn:
        # The inventory table is created by safe_device_admin.init_safe_admin_db.
        df = pd.read_sql_query(
            """
            SELECT
                inv.mac,
                inv.ip,
                inv.hostname,
                inv.alias,
                inv.owner,
                inv.trust_status,
                inv.last_seen,
                COALESCE(pc.role, 'unknown') AS role,
                COALESCE(pc.managed, 0) AS managed,
                COALESCE(pc.is_main_device, 0) AS is_main_device,
                COALESCE(pc.bedtime_start, '') AS bedtime_start,
                COALESCE(pc.bedtime_end, '') AS bedtime_end,
                pc.daily_limit_minutes,
                COALESCE(pc.notes, '') AS parental_notes
            FROM device_inventory inv
            LEFT JOIN device_parental_profile pc ON pc.mac = inv.mac
            ORDER BY
                COALESCE(pc.is_main_device, 0) DESC,
                COALESCE(pc.managed, 0) DESC,
                inv.last_seen DESC
            """,
            conn,
        )
    return df


def fetch_control_actions(db_path: str | Path, limit: int = 200) -> pd.DataFrame:
    init_parental_control_db(db_path)
    with _connect(db_path) as conn:
        return pd.read_sql_query(
            """
            SELECT timestamp, mac, action, requested_by, dry_run, duration_minutes, status, message, http_status
            FROM device_control_actions
            ORDER BY id DESC
            LIMIT ?
            """,
            conn,
            params=[int(limit)],
        )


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


def _build_action_url(config: RouterControlConfig, action: str) -> str:
    path = config.pause_path if action == "pause" else config.resume_path
    # urljoin prevents simple duplicate slashes while keeping endpoint under the configured base host.
    return urljoin(config.base_url.rstrip("/") + "/", path.lstrip("/"))


def _post_router_action(
    config: RouterControlConfig,
    mac: str,
    action: str,
    duration_minutes: Optional[int],
) -> tuple[str, str, Optional[int]]:
    ok, reason = _is_private_or_local_url(config.base_url)
    if not ok:
        return "blocked", reason, None

    url = _build_action_url(config, action)
    parsed_base = urlparse(config.base_url)
    parsed_action = urlparse(url)
    if parsed_base.hostname != parsed_action.hostname:
        return "blocked", "Endpoint действия должен находиться на том же host, что и base URL роутера", None

    headers = {"Accept": "application/json", "Content-Type": "application/json"}
    if config.token:
        headers["Authorization"] = f"Bearer {config.token}"
    auth = (config.username, config.password) if config.username or config.password else None
    payload = {
        "mac": mac,
        "action": action,
        "duration_minutes": duration_minutes,
        "source": "wifi-monitor-parental-control",
    }

    try:
        response = requests.post(url, headers=headers, auth=auth, data=json.dumps(payload), timeout=config.timeout)
        if 200 <= response.status_code < 300:
            return "success", f"Роутер принял действие {action} для {mac}", response.status_code
        return "error", f"Роутер вернул HTTP {response.status_code}: {response.text[:300]}", response.status_code
    except Exception as exc:
        return "error", f"Ошибка запроса к API роутера: {exc}", None


def _get_profile_row(db_path: str | Path, mac: str) -> Optional[sqlite3.Row]:
    init_parental_control_db(db_path)
    with _connect(db_path) as conn:
        return conn.execute(
            "SELECT * FROM device_parental_profile WHERE mac = ?",
            (normalize_mac(mac),),
        ).fetchone()


def apply_parental_action(
    db_path: str | Path,
    mac: str,
    action: str,
    requested_by: str,
    config: RouterControlConfig,
    duration_minutes: Optional[int] = None,
) -> tuple[bool, str]:
    """
    Apply a safe parental-control action through an official router API.

    Safeguards:
    - action must be pause/resume;
    - target must be marked as role='child' and managed=True;
    - main/admin device cannot be targeted;
    - dry-run mode logs the action without network request;
    - non-dry-run requests are allowed only to private/local router URLs.
    """
    mac = normalize_mac(mac)
    if not mac:
        return False, "Некорректный MAC-адрес"
    if action not in ALLOWED_ACTIONS:
        return False, f"Недопустимое действие: {action}"

    profile = _get_profile_row(db_path, mac)
    if profile is None:
        msg = "Сначала создайте профиль родительского контроля для этого устройства"
        log_parental_action(db_path, mac, action, requested_by, config.dry_run, duration_minutes, "blocked", msg)
        return False, msg
    if int(profile["is_main_device"] or 0) == 1 or profile["role"] == "admin":
        msg = "Администраторское/главное устройство защищено от управляющих действий"
        log_parental_action(db_path, mac, action, requested_by, config.dry_run, duration_minutes, "blocked", msg)
        return False, msg
    if profile["role"] != "child" or int(profile["managed"] or 0) != 1:
        msg = "Для управления устройство должно иметь роль 'child' и флаг 'управляемое'"
        log_parental_action(db_path, mac, action, requested_by, config.dry_run, duration_minutes, "blocked", msg)
        return False, msg

    if config.dry_run:
        msg = f"DRY-RUN: действие {action} для {mac} только записано в журнал, запрос к роутеру не отправлялся"
        log_parental_action(db_path, mac, action, requested_by, True, duration_minutes, "dry_run", msg)
        return True, msg

    status, message, http_status = _post_router_action(config, mac, action, duration_minutes)
    log_parental_action(db_path, mac, action, requested_by, False, duration_minutes, status, message, http_status)
    return status == "success", message


def parental_recommendations() -> list[str]:
    return [
        "Используйте эту вкладку только для своей домашней сети и своих устройств.",
        "Сначала отметьте свое устройство как 'admin/main' — оно будет защищено от случайной паузы.",
        "Детские устройства отмечайте как role='child' и включайте флаг 'управляемое'.",
        "Оставляйте DRY-RUN включенным, пока не проверите API роутера и формат endpoint-ов.",
        "Для реального применения используйте только официальный API, приложение или веб-панель роутера.",
        "Не используйте deauth, ARP spoofing, подмену DNS или другие методы воздействия на чужие устройства.",
    ]
