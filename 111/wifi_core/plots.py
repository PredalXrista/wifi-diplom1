from __future__ import annotations

from pathlib import Path
from typing import Dict

import matplotlib.pyplot as plt
import pandas as pd


def _prepare_df(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    if df.empty:
        return df
    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
    return df.sort_values("timestamp")


def _save_line_chart(df: pd.DataFrame, y_cols: list[str], title: str, ylabel: str, path: Path) -> None:
    fig, ax = plt.subplots(figsize=(10, 4.8))
    for col in y_cols:
        if col in df.columns and pd.to_numeric(df[col], errors="coerce").notna().any():
            ax.plot(df["timestamp"], pd.to_numeric(df[col], errors="coerce"), marker="o", linewidth=1.5, label=col)
    ax.set_title(title)
    ax.set_xlabel("Время")
    ax.set_ylabel(ylabel)
    ax.grid(True, alpha=0.35)
    if ax.lines:
        ax.legend()
    fig.autofmt_xdate()
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)


def make_charts(df: pd.DataFrame, out_dir: str | Path) -> Dict[str, Path]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    df = _prepare_df(df)
    paths: Dict[str, Path] = {}
    if df.empty:
        return paths

    chart_specs = [
        ("speed", ["download_mbps", "upload_mbps"], "Скорость интернета", "Mbps", "01_speed_mbps.png"),
        ("ping", ["ping_ms"], "Ping", "ms", "02_ping_ms.png"),
        ("signal", ["signal_percent"], "Уровень сигнала Wi-Fi", "%", "03_signal_percent.png"),
        ("connections", ["connection_count"], "Количество подключений/переподключений", "count", "04_connection_count.png"),
        ("clients", ["clients_count"], "Количество клиентов сети", "count", "05_clients_count.png"),
    ]
    for key, cols, title, ylabel, filename in chart_specs:
        path = out_dir / filename
        _save_line_chart(df, cols, title, ylabel, path)
        paths[key] = path
    return paths
