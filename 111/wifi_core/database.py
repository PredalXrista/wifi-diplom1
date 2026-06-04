from __future__ import annotations

import csv
import json
import sqlite3
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

import pandas as pd

from .models import Measurement, now_iso


MEASUREMENT_COLUMNS = [
    "timestamp",
    "os_name",
    "connected",
    "ssid",
    "bssid",
    "signal_percent",
    "signal_dbm",
    "rx_rate_mbps",
    "tx_rate_mbps",
    "link_speed_mbps",
    "download_mbps",
    "upload_mbps",
    "ping_ms",
    "speedtest_server",
    "connection_event",
    "connection_count",
    "clients_count",
    "clients_source",
    "errors",
    "location",
    "scenario",
]


def connect(db_path: str | Path) -> sqlite3.Connection:
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: str | Path) -> None:
    with connect(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS measurements (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                os_name TEXT,
                connected INTEGER NOT NULL DEFAULT 0,
                ssid TEXT,
                bssid TEXT,
                signal_percent REAL,
                signal_dbm REAL,
                rx_rate_mbps REAL,
                tx_rate_mbps REAL,
                link_speed_mbps REAL,
                download_mbps REAL,
                upload_mbps REAL,
                ping_ms REAL,
                speedtest_server TEXT,
                connection_event INTEGER NOT NULL DEFAULT 0,
                connection_count INTEGER NOT NULL DEFAULT 0,
                clients_count INTEGER,
                clients_source TEXT,
                errors TEXT,
                location TEXT,
                scenario TEXT
            );

            CREATE TABLE IF NOT EXISTS state (
                key TEXT PRIMARY KEY,
                value TEXT
            );

            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                severity TEXT NOT NULL,
                alert_type TEXT NOT NULL,
                message TEXT NOT NULL,
                measurement_id INTEGER,
                acknowledged INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY(measurement_id) REFERENCES measurements(id)
            );

            CREATE INDEX IF NOT EXISTS idx_measurements_timestamp
                ON measurements(timestamp);

            CREATE INDEX IF NOT EXISTS idx_alerts_timestamp
                ON alerts(timestamp);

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


def _ensure_measurement_columns(conn: sqlite3.Connection) -> None:
    existing = {row["name"] for row in conn.execute("PRAGMA table_info(measurements)").fetchall()}
    for column, sql_type in {"location": "TEXT", "scenario": "TEXT"}.items():
        if column not in existing:
            conn.execute(f"ALTER TABLE measurements ADD COLUMN {column} {sql_type}")


def _clean_value(value: Any) -> Any:
    if isinstance(value, bool):
        return int(value)
    return value


def insert_measurement(db_path: str | Path, measurement: Measurement) -> int:
    init_db(db_path)
    data = measurement.to_dict()
    columns = MEASUREMENT_COLUMNS
    values = [_clean_value(data.get(c)) for c in columns]
    placeholders = ", ".join(["?"] * len(columns))
    sql = f"INSERT INTO measurements ({', '.join(columns)}) VALUES ({placeholders})"
    with connect(db_path) as conn:
        # Migration for existing databases created before the Expert Mode update.
        # CREATE TABLE IF NOT EXISTS does not add new columns to an already existing table,
        # so location/scenario must be added manually before INSERT.
        _ensure_measurement_columns(conn)
        cur = conn.execute(sql, values)
        conn.commit()
        return int(cur.lastrowid)


def get_state(db_path: str | Path, key: str, default: Optional[str] = None) -> Optional[str]:
    init_db(db_path)
    with connect(db_path) as conn:
        row = conn.execute("SELECT value FROM state WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else default


def set_state(db_path: str | Path, key: str, value: Any) -> None:
    init_db(db_path)
    value_str = json.dumps(value, ensure_ascii=False) if isinstance(value, (dict, list)) else str(value)
    with connect(db_path) as conn:
        conn.execute(
            "INSERT INTO state(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value_str),
        )
        conn.commit()


def get_int_state(db_path: str | Path, key: str, default: int = 0) -> int:
    raw = get_state(db_path, key)
    try:
        return int(raw) if raw is not None else default
    except ValueError:
        return default


def fetch_measurements(
    db_path: str | Path,
    limit: Optional[int] = None,
    since_hours: Optional[float] = None,
) -> pd.DataFrame:
    init_db(db_path)
    where = ""
    params: List[Any] = []
    if since_hours is not None:
        where = "WHERE timestamp >= datetime('now', ?)"
        params.append(f"-{float(since_hours)} hours")
    order = "ORDER BY timestamp ASC"
    limit_sql = ""
    if limit:
        # Latest N rows, then re-sort in pandas for normal chart order.
        order = "ORDER BY timestamp DESC"
        limit_sql = "LIMIT ?"
        params.append(int(limit))
    sql = f"SELECT * FROM measurements {where} {order} {limit_sql}"
    with connect(db_path) as conn:
        df = pd.read_sql_query(sql, conn, params=params)
    if not df.empty:
        df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
        df["connected"] = df["connected"].astype(bool)
        df["connection_event"] = df["connection_event"].astype(bool)
        df = df.sort_values("timestamp")
    return df


def fetch_alerts(db_path: str | Path, limit: int = 100) -> pd.DataFrame:
    init_db(db_path)
    with connect(db_path) as conn:
        df = pd.read_sql_query(
            "SELECT * FROM alerts ORDER BY timestamp DESC LIMIT ?",
            conn,
            params=[int(limit)],
        )
    if not df.empty:
        df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
    return df


def insert_alert(
    db_path: str | Path,
    severity: str,
    alert_type: str,
    message: str,
    measurement_id: Optional[int] = None,
) -> int:
    init_db(db_path)
    with connect(db_path) as conn:
        cur = conn.execute(
            """
            INSERT INTO alerts(timestamp, severity, alert_type, message, measurement_id)
            VALUES (?, ?, ?, ?, ?)
            """,
            (now_iso(), severity, alert_type, message, measurement_id),
        )
        conn.commit()
        return int(cur.lastrowid)


def acknowledge_alert(db_path: str | Path, alert_id: int) -> None:
    init_db(db_path)
    with connect(db_path) as conn:
        conn.execute("UPDATE alerts SET acknowledged = 1 WHERE id = ?", (int(alert_id),))
        conn.commit()


def export_measurements_csv(db_path: str | Path, csv_path: str | Path) -> Path:
    df = fetch_measurements(db_path)
    csv_path = Path(csv_path)
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(csv_path, index=False, encoding="utf-8-sig")
    return csv_path


def clear_data(db_path: str | Path) -> None:
    init_db(db_path)
    with connect(db_path) as conn:
        conn.execute("DELETE FROM alerts")
        conn.execute("DELETE FROM measurements")
        conn.execute("DELETE FROM state")
        conn.commit()
