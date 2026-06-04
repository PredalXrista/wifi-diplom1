from __future__ import annotations

"""
Safe device administration module.

This module is intentionally READ-ONLY with respect to network devices.
It can discover visible devices, store an inventory, add labels/notes, and
produce recommendations. It does NOT disconnect, block, deauth, pause, kick,
change router ACLs, or modify any remote device/router configuration.
"""

import csv
import json
import re
import sqlite3
import subprocess
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable, Optional

import pandas as pd
import requests


MAC_RE = re.compile(r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}")
IP_RE = re.compile(r"(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)")
READ_ONLY_NOTICE = (
    "Безопасный режим: приложение не отключает, не блокирует и не изменяет "
    "устройства или настройки роутера. Доступны только наблюдение, учет, метки, "
    "заметки и рекомендации."
)


@dataclass
class SafeDevice:
    mac: str
    ip: str = ""
    hostname: str = ""
    source: str = ""
    last_seen: str = ""
    alias: str = ""
    owner: str = ""
    trust_status: str = "unknown"  # unknown | trusted | guest | suspicious
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def now_iso() -> str:
    return datetime.now().replace(microsecond=0).isoformat()


def normalize_mac(value: str) -> str:
    value = (value or "").strip().replace("-", ":").lower()
    match = MAC_RE.search(value)
    return match.group(0).replace("-", ":").lower() if match else ""


def _connect(db_path: str | Path) -> sqlite3.Connection:
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_safe_admin_db(db_path: str | Path) -> None:
    with _connect(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS device_inventory (
                mac TEXT PRIMARY KEY,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                ip TEXT,
                hostname TEXT,
                source TEXT,
                alias TEXT,
                owner TEXT,
                trust_status TEXT NOT NULL DEFAULT 'unknown',
                notes TEXT
            );

            CREATE TABLE IF NOT EXISTS device_admin_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                message TEXT NOT NULL,
                mac TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_device_inventory_last_seen
                ON device_inventory(last_seen);
            CREATE INDEX IF NOT EXISTS idx_device_admin_audit_timestamp
                ON device_admin_audit(timestamp);
            """
        )
        conn.commit()


def audit(db_path: str | Path, event_type: str, message: str, mac: str = "") -> None:
    init_safe_admin_db(db_path)
    with _connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO device_admin_audit(timestamp, event_type, message, mac)
            VALUES (?, ?, ?, ?)
            """,
            (now_iso(), event_type, message, normalize_mac(mac)),
        )
        conn.commit()


def _run(cmd: list[str], timeout: int = 8) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except Exception as exc:
        return 1, "", str(exc)


def _parse_arp_output(text: str) -> list[SafeDevice]:
    devices: dict[str, SafeDevice] = {}
    for line in text.splitlines():
        mac_match = MAC_RE.search(line)
        if not mac_match:
            continue
        mac = normalize_mac(mac_match.group(0))
        if mac in {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}:
            continue
        ip_match = IP_RE.search(line)
        ip = ip_match.group(0) if ip_match else ""
        devices[mac] = SafeDevice(mac=mac, ip=ip, source="local ARP cache", last_seen=now_iso())
    return sorted(devices.values(), key=lambda d: (d.ip, d.mac))


def scan_from_arp() -> tuple[list[SafeDevice], str]:
    """Read-only discovery through the local ARP/neighbor cache."""
    code, out, err = _run(["arp", "-a"], timeout=8)
    if code != 0:
        return [], err or "Команда arp -a не выполнена"
    return _parse_arp_output(out), ""


def _find_client_container(data: Any) -> Any:
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in ["clients", "devices", "hosts", "leases", "stations", "data"]:
            value = data.get(key)
            if isinstance(value, (list, dict)):
                return value
    return data


def _client_from_mapping(item: dict[str, Any], source: str) -> Optional[SafeDevice]:
    mac = normalize_mac(str(item.get("mac") or item.get("macAddress") or item.get("hwaddr") or item.get("id") or ""))
    if not mac:
        # Sometimes the MAC is embedded in a nested object or text value.
        for value in item.values():
            if isinstance(value, str):
                mac = normalize_mac(value)
                if mac:
                    break
    if not mac:
        return None
    ip = str(item.get("ip") or item.get("ipAddress") or item.get("address") or item.get("host") or "")
    if ip and not IP_RE.search(ip):
        ip = ""
    hostname = str(item.get("hostname") or item.get("hostName") or item.get("name") or item.get("deviceName") or "")
    return SafeDevice(mac=mac, ip=ip, hostname=hostname, source=source, last_seen=now_iso())


def parse_clients_json(data: Any, source: str = "router HTTP JSON API") -> list[SafeDevice]:
    container = _find_client_container(data)
    devices: dict[str, SafeDevice] = {}

    if isinstance(container, dict):
        iterable: Iterable[Any] = container.values()
    elif isinstance(container, list):
        iterable = container
    else:
        iterable = []

    for item in iterable:
        device: Optional[SafeDevice] = None
        if isinstance(item, dict):
            device = _client_from_mapping(item, source)
        elif isinstance(item, str):
            mac = normalize_mac(item)
            if mac:
                device = SafeDevice(mac=mac, source=source, last_seen=now_iso())
        if device and device.mac not in {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}:
            devices[device.mac] = device

    return sorted(devices.values(), key=lambda d: (d.ip, d.hostname, d.mac))


def scan_from_http_json(
    url: str,
    token: str = "",
    username: str = "",
    password: str = "",
    timeout: int = 8,
) -> tuple[list[SafeDevice], str]:
    """
    Read-only discovery through a router/controller JSON endpoint.
    Only GET is used. No write requests are sent.
    """
    if not url:
        return [], "URL API роутера пустой"
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    auth = (username, password) if username or password else None
    try:
        response = requests.get(url, headers=headers, auth=auth, timeout=timeout)
        response.raise_for_status()
        devices = parse_clients_json(response.json(), source=f"router HTTP JSON API: {url}")
        return devices, "" if devices else "JSON получен, но список устройств с MAC-адресами не найден"
    except Exception as exc:
        return [], f"Ошибка чтения HTTP JSON API роутера: {exc}"


def discover_devices(
    mode: str,
    url: str = "",
    token: str = "",
    username: str = "",
    password: str = "",
) -> tuple[list[SafeDevice], str]:
    mode = (mode or "arp").lower()
    if mode == "arp":
        return scan_from_arp()
    if mode == "http-json":
        return scan_from_http_json(url=url, token=token, username=username, password=password)
    return [], "Выберите режим ARP или HTTP JSON API"


def upsert_devices(db_path: str | Path, devices: Iterable[SafeDevice]) -> int:
    init_safe_admin_db(db_path)
    count = 0
    with _connect(db_path) as conn:
        for device in devices:
            mac = normalize_mac(device.mac)
            if not mac:
                continue
            conn.execute(
                """
                INSERT INTO device_inventory(
                    mac, first_seen, last_seen, ip, hostname, source, alias, owner, trust_status, notes
                ) VALUES (?, ?, ?, ?, ?, ?, '', '', 'unknown', '')
                ON CONFLICT(mac) DO UPDATE SET
                    last_seen = excluded.last_seen,
                    ip = COALESCE(NULLIF(excluded.ip, ''), device_inventory.ip),
                    hostname = COALESCE(NULLIF(excluded.hostname, ''), device_inventory.hostname),
                    source = excluded.source
                """,
                (
                    mac,
                    device.last_seen or now_iso(),
                    device.last_seen or now_iso(),
                    device.ip,
                    device.hostname,
                    device.source,
                ),
            )
            count += 1
        conn.commit()
    if count:
        audit(db_path, "scan", f"Обнаружено/обновлено устройств: {count}")
    return count


def fetch_inventory(db_path: str | Path) -> pd.DataFrame:
    init_safe_admin_db(db_path)
    with _connect(db_path) as conn:
        df = pd.read_sql_query(
            """
            SELECT mac, ip, hostname, alias, owner, trust_status, first_seen, last_seen, source, notes
            FROM device_inventory
            ORDER BY
                CASE trust_status
                    WHEN 'suspicious' THEN 0
                    WHEN 'unknown' THEN 1
                    WHEN 'guest' THEN 2
                    WHEN 'trusted' THEN 3
                    ELSE 4
                END,
                last_seen DESC
            """,
            conn,
        )
    return df


def update_device_metadata(
    db_path: str | Path,
    mac: str,
    alias: str = "",
    owner: str = "",
    trust_status: str = "unknown",
    notes: str = "",
) -> None:
    mac = normalize_mac(mac)
    if not mac:
        raise ValueError("Некорректный MAC-адрес")
    allowed = {"unknown", "trusted", "guest", "suspicious"}
    if trust_status not in allowed:
        raise ValueError(f"Недопустимый статус: {trust_status}")
    init_safe_admin_db(db_path)
    with _connect(db_path) as conn:
        conn.execute(
            """
            UPDATE device_inventory
            SET alias = ?, owner = ?, trust_status = ?, notes = ?
            WHERE mac = ?
            """,
            (alias.strip(), owner.strip(), trust_status, notes.strip(), mac),
        )
        conn.commit()
    audit(db_path, "metadata_update", f"Обновлена карточка устройства: {mac}", mac=mac)


def fetch_audit_log(db_path: str | Path, limit: int = 100) -> pd.DataFrame:
    init_safe_admin_db(db_path)
    with _connect(db_path) as conn:
        return pd.read_sql_query(
            "SELECT timestamp, event_type, mac, message FROM device_admin_audit ORDER BY id DESC LIMIT ?",
            conn,
            params=[int(limit)],
        )


def export_inventory_csv(db_path: str | Path, out_path: str | Path) -> Path:
    df = fetch_inventory(db_path)
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(out_path, index=False, encoding="utf-8-sig")
    audit(db_path, "export", f"Экспортирован инвентарный список: {out_path}")
    return out_path


def inventory_summary(df: pd.DataFrame) -> dict[str, int]:
    if df.empty:
        return {"total": 0, "trusted": 0, "guest": 0, "unknown": 0, "suspicious": 0}
    values = df["trust_status"].fillna("unknown").value_counts().to_dict()
    return {
        "total": int(len(df)),
        "trusted": int(values.get("trusted", 0)),
        "guest": int(values.get("guest", 0)),
        "unknown": int(values.get("unknown", 0)),
        "suspicious": int(values.get("suspicious", 0)),
    }


def recommendations_for_inventory(df: pd.DataFrame) -> list[str]:
    if df.empty:
        return [
            "Выполните безопасное сканирование ARP или чтение официального API роутера, чтобы сформировать инвентарный список.",
            "Сравните найденные MAC-адреса с устройствами, которые действительно должны быть в сети.",
        ]

    summary = inventory_summary(df)
    recs: list[str] = []
    if summary["unknown"]:
        recs.append(
            f"Есть неизвестные устройства: {summary['unknown']}. Проверьте их в панели роутера, подпишите владельца и назначьте статус."
        )
    if summary["suspicious"]:
        recs.append(
            f"Есть устройства со статусом 'подозрительное': {summary['suspicious']}. Проверьте журнал роутера и физическое соответствие устройству."
        )
    recs.extend(
        [
            "Используйте WPA2-Personal/WPA3-Personal с длинным уникальным паролем.",
            "Отключите WPS, если он не нужен.",
            "Создайте гостевую Wi‑Fi-сеть для временных устройств и IoT, если роутер это поддерживает.",
            "Обновляйте прошивку роутера и регулярно проверяйте список клиентов в официальной панели управления.",
            "Любые реальные блокировки или ограничения выполняйте только вручную в админ-панели вашего роутера и только для своей сети.",
        ]
    )
    return recs
