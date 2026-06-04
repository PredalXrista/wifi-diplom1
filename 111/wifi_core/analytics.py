from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Optional

import pandas as pd

from .database import fetch_measurements


NUMERIC_COLUMNS = [
    "signal_percent",
    "signal_dbm",
    "rx_rate_mbps",
    "tx_rate_mbps",
    "link_speed_mbps",
    "download_mbps",
    "upload_mbps",
    "ping_ms",
    "connection_count",
    "clients_count",
]


def _safe_stat(series: pd.Series, fn: str) -> Optional[float]:
    series = pd.to_numeric(series, errors="coerce").dropna()
    if series.empty:
        return None
    value = getattr(series, fn)()
    return round(float(value), 2)


def summarize_dataframe(df: pd.DataFrame) -> Dict[str, Any]:
    if df.empty:
        return {
            "measurements": 0,
            "connected_measurements": 0,
            "availability_percent": None,
            "first_timestamp": None,
            "last_timestamp": None,
            "connection_count": 0,
            "connection_events": 0,
            "ssid_list": [],
            "bssid_list": [],
            "stats": {},
        }

    out: Dict[str, Any] = {}
    out["measurements"] = int(len(df))
    out["connected_measurements"] = int(df["connected"].sum()) if "connected" in df else 0
    out["availability_percent"] = round(out["connected_measurements"] / out["measurements"] * 100, 2)
    out["first_timestamp"] = str(df["timestamp"].min())
    out["last_timestamp"] = str(df["timestamp"].max())
    out["connection_count"] = int(pd.to_numeric(df.get("connection_count", pd.Series(dtype=float)), errors="coerce").max() or 0)
    out["connection_events"] = int(df.get("connection_event", pd.Series(dtype=bool)).astype(bool).sum()) if "connection_event" in df else 0
    out["ssid_list"] = sorted([x for x in df.get("ssid", pd.Series(dtype=str)).dropna().unique().tolist() if str(x).strip()])
    out["bssid_list"] = sorted([x for x in df.get("bssid", pd.Series(dtype=str)).dropna().unique().tolist() if str(x).strip()])

    stats: Dict[str, Dict[str, Optional[float]]] = {}
    for col in NUMERIC_COLUMNS:
        if col in df.columns:
            stats[col] = {
                "min": _safe_stat(df[col], "min"),
                "avg": _safe_stat(df[col], "mean"),
                "max": _safe_stat(df[col], "max"),
            }
    out["stats"] = stats
    return out


def summarize_db(db_path: str | Path, since_hours: Optional[float] = None) -> Dict[str, Any]:
    return summarize_dataframe(fetch_measurements(db_path, since_hours=since_hours))


def quality_status(summary: Dict[str, Any]) -> str:
    if summary.get("measurements", 0) == 0:
        return "Нет данных"
    availability = summary.get("availability_percent")
    avg_download = summary.get("stats", {}).get("download_mbps", {}).get("avg")
    avg_ping = summary.get("stats", {}).get("ping_ms", {}).get("avg")
    if availability is not None and availability < 90:
        return "Плохая стабильность"
    if avg_download is not None and avg_download < 10:
        return "Низкая скорость"
    if avg_ping is not None and avg_ping > 100:
        return "Высокая задержка"
    return "Норма"
