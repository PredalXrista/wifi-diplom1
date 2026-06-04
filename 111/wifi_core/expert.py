from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

import pandas as pd


def _num(series: pd.Series) -> pd.Series:
    return pd.to_numeric(series, errors="coerce")


def _avg(df: pd.DataFrame, column: str) -> Optional[float]:
    if df.empty or column not in df.columns:
        return None
    value = _num(df[column]).mean()
    if pd.isna(value):
        return None
    return round(float(value), 2)


def _latest(df: pd.DataFrame, column: str) -> Optional[float]:
    if df.empty or column not in df.columns:
        return None
    values = _num(df[column]).dropna()
    if values.empty:
        return None
    return round(float(values.iloc[-1]), 2)


def score_to_status(score: int) -> str:
    if score >= 85:
        return "Отличное качество"
    if score >= 70:
        return "Хорошее качество"
    if score >= 50:
        return "Среднее качество"
    if score >= 30:
        return "Плохое качество"
    return "Критическое качество"


def calculate_quality_score(df: pd.DataFrame) -> Dict[str, Any]:
    """Return 0..100 Wi-Fi quality score based on availability, signal, speed, ping and stability."""
    if df.empty:
        return {
            "score": 0,
            "status": "Нет данных",
            "main_problem": "Недостаточно измерений",
            "components": {},
        }

    connected = df["connected"].astype(bool) if "connected" in df.columns else pd.Series([False] * len(df))
    availability = float(connected.mean() * 100) if len(df) else 0.0

    signal_avg = _avg(df, "signal_percent")
    download_avg = _avg(df, "download_mbps")
    upload_avg = _avg(df, "upload_mbps")
    ping_avg = _avg(df, "ping_ms")
    events = int(df.get("connection_event", pd.Series(dtype=bool)).astype(bool).sum()) if "connection_event" in df else 0

    availability_score = max(0.0, min(100.0, availability))
    signal_score = 50.0 if signal_avg is None else max(0.0, min(100.0, signal_avg))
    download_score = 50.0 if download_avg is None else max(0.0, min(100.0, download_avg / 50.0 * 100.0))
    upload_score = 50.0 if upload_avg is None else max(0.0, min(100.0, upload_avg / 15.0 * 100.0))
    ping_score = 50.0 if ping_avg is None else max(0.0, min(100.0, 100.0 - max(0.0, ping_avg - 20.0) / 180.0 * 100.0))
    stability_score = max(0.0, min(100.0, 100.0 - events * 8.0))

    components = {
        "Доступность": round(availability_score, 1),
        "Сигнал": round(signal_score, 1),
        "Download": round(download_score, 1),
        "Upload": round(upload_score, 1),
        "Ping": round(ping_score, 1),
        "Стабильность": round(stability_score, 1),
    }
    weights = {
        "Доступность": 0.25,
        "Сигнал": 0.20,
        "Download": 0.20,
        "Upload": 0.10,
        "Ping": 0.15,
        "Стабильность": 0.10,
    }
    total = sum(components[key] * weights[key] for key in components)
    score = int(round(total))
    weakest = min(components, key=components.get)
    return {
        "score": score,
        "status": score_to_status(score),
        "main_problem": weakest,
        "components": components,
        "raw": {
            "availability_percent": round(availability, 2),
            "avg_signal_percent": signal_avg,
            "avg_download_mbps": download_avg,
            "avg_upload_mbps": upload_avg,
            "avg_ping_ms": ping_avg,
            "connection_events": events,
        },
    }


def generate_recommendations(df: pd.DataFrame) -> List[str]:
    if df.empty:
        return ["Соберите первые измерения: нажмите «Одно измерение» или запустите мониторинг на 30–60 минут."]

    recs: List[str] = []
    score = calculate_quality_score(df)
    raw = score.get("raw", {})
    signal = raw.get("avg_signal_percent")
    download = raw.get("avg_download_mbps")
    upload = raw.get("avg_upload_mbps")
    ping = raw.get("avg_ping_ms")
    availability = raw.get("availability_percent")
    events = raw.get("connection_events", 0)

    if availability is not None and availability < 95:
        recs.append("Есть потери доступности. Проверьте стабильность питания роутера, кабель провайдера и частоту переподключений.")
    if signal is not None and signal < 45:
        recs.append("Слабый сигнал Wi‑Fi. Переместите роутер ближе к центру помещения или проверьте покрытие в проблемной зоне.")
    elif signal is not None and signal < 65:
        recs.append("Сигнал средний. Для улучшения скорости попробуйте поднять роутер выше и убрать препятствия рядом с антеннами.")
    if download is not None and download < 10:
        recs.append("Низкая скорость download. Проверьте тариф, загрузку сети другими устройствами и повторите тест рядом с роутером.")
    if upload is not None and upload < 3:
        recs.append("Низкая скорость upload. Это может мешать видеосвязи и облачным сервисам; проверьте нагрузку и канал провайдера.")
    if ping is not None and ping > 100:
        recs.append("Высокий ping. Возможна перегрузка сети, слабый сигнал или задержки у провайдера, особенно в вечернее время.")
    if events and events >= 3:
        recs.append("Зафиксировано несколько переподключений. Проверьте роуминг между точками доступа, стабильность драйвера Wi‑Fi и помехи.")

    latest_signal = _latest(df, "signal_percent")
    latest_ping = _latest(df, "ping_ms")
    if latest_signal is not None and signal is not None and latest_signal + 10 < signal:
        recs.append("Последний уровень сигнала заметно ниже среднего. Возможно, устройство переместилось в зону слабого покрытия.")
    if latest_ping is not None and ping is not None and latest_ping > ping * 1.5 and latest_ping > 80:
        recs.append("Последний ping хуже среднего. Рекомендуется повторить проверку и посмотреть активные устройства в сети.")

    if not recs:
        recs.append("Критичных проблем не обнаружено. Для демонстрации можно собрать данные в разных комнатах и сравнить покрытие.")
    return recs


def find_problem_periods(df: pd.DataFrame, thresholds: Optional[Dict[str, float]] = None) -> pd.DataFrame:
    if df.empty:
        return pd.DataFrame(columns=["start", "end", "problem", "details", "measurements"])
    thresholds = thresholds or {}
    min_signal = float(thresholds.get("min_signal_percent", 45))
    min_download = float(thresholds.get("min_download_mbps", 10))
    min_upload = float(thresholds.get("min_upload_mbps", 3))
    max_ping = float(thresholds.get("max_ping_ms", 100))

    work = df.copy()
    work["timestamp"] = pd.to_datetime(work["timestamp"], errors="coerce")
    work = work.dropna(subset=["timestamp"]).sort_values("timestamp")
    rows: List[Dict[str, Any]] = []

    for _, row in work.iterrows():
        problems: List[str] = []
        details: List[str] = []
        if "connected" in row and not bool(row.get("connected")):
            problems.append("Нет подключения")
        signal = pd.to_numeric(row.get("signal_percent"), errors="coerce")
        download = pd.to_numeric(row.get("download_mbps"), errors="coerce")
        upload = pd.to_numeric(row.get("upload_mbps"), errors="coerce")
        ping = pd.to_numeric(row.get("ping_ms"), errors="coerce")
        if pd.notna(signal) and float(signal) < min_signal:
            problems.append("Слабый сигнал")
            details.append(f"signal={float(signal):.1f}%")
        if pd.notna(download) and float(download) < min_download:
            problems.append("Низкий download")
            details.append(f"download={float(download):.1f} Mbps")
        if pd.notna(upload) and float(upload) < min_upload:
            problems.append("Низкий upload")
            details.append(f"upload={float(upload):.1f} Mbps")
        if pd.notna(ping) and float(ping) > max_ping:
            problems.append("Высокий ping")
            details.append(f"ping={float(ping):.1f} ms")
        if problems:
            rows.append({
                "start": row["timestamp"],
                "end": row["timestamp"],
                "problem": ", ".join(sorted(set(problems))),
                "details": "; ".join(details),
                "measurements": 1,
            })

    if not rows:
        return pd.DataFrame(columns=["start", "end", "problem", "details", "measurements"])

    result: List[Dict[str, Any]] = []
    for row in rows:
        if result and row["problem"] == result[-1]["problem"]:
            result[-1]["end"] = row["end"]
            result[-1]["details"] = (result[-1]["details"] + " | " + row["details"]).strip(" |")
            result[-1]["measurements"] += 1
        else:
            result.append(row)
    return pd.DataFrame(result)


def predict_degradation(df: pd.DataFrame, window: int = 3) -> Dict[str, Any]:
    if df.empty or len(df) < window:
        return {"risk": "Недостаточно данных", "messages": ["Нужно минимум 3 измерения подряд для простого прогноза."], "level": 0}
    work = df.copy().sort_values("timestamp").tail(window)
    messages: List[str] = []
    level = 0

    def decreasing(column: str) -> bool:
        values = _num(work[column]).dropna().tolist() if column in work.columns else []
        return len(values) >= window and all(values[i] > values[i + 1] for i in range(len(values) - 1))

    def increasing(column: str) -> bool:
        values = _num(work[column]).dropna().tolist() if column in work.columns else []
        return len(values) >= window and all(values[i] < values[i + 1] for i in range(len(values) - 1))

    if decreasing("signal_percent"):
        messages.append("Сигнал снижается несколько измерений подряд — возможен уход в зону слабого покрытия.")
        level += 1
    if decreasing("download_mbps"):
        messages.append("Download снижается несколько измерений подряд — возможна растущая нагрузка на сеть.")
        level += 1
    if increasing("ping_ms"):
        messages.append("Ping растет несколько измерений подряд — возможна перегрузка или ухудшение канала.")
        level += 1

    if not messages:
        messages.append("Явного ухудшения по последним измерениям не обнаружено.")
    risk = "Высокий риск ухудшения" if level >= 2 else "Есть признаки ухудшения" if level == 1 else "Риск низкий"
    return {"risk": risk, "messages": messages, "level": level}


def location_quality_table(df: pd.DataFrame) -> pd.DataFrame:
    if df.empty or "location" not in df.columns:
        return pd.DataFrame()
    work = df.copy()
    work["location"] = work["location"].fillna("").astype(str).str.strip()
    work = work[work["location"] != ""]
    if work.empty:
        return pd.DataFrame()
    rows: List[Dict[str, Any]] = []
    for location, group in work.groupby("location"):
        score = calculate_quality_score(group)
        rows.append({
            "Зона": location,
            "Измерений": int(len(group)),
            "Оценка": score["score"],
            "Статус": score["status"],
            "Средний сигнал, %": _avg(group, "signal_percent"),
            "Средний download, Mbps": _avg(group, "download_mbps"),
            "Средний ping, ms": _avg(group, "ping_ms"),
            "Главная проблема": score["main_problem"],
        })
    return pd.DataFrame(rows).sort_values(["Оценка", "Измерений"], ascending=[True, False])


def compare_scenarios(df: pd.DataFrame, before: str, after: str) -> Dict[str, Any]:
    if df.empty or "scenario" not in df.columns:
        return {"error": "Нет данных сценариев для сравнения."}
    before_df = df[df["scenario"].fillna("").astype(str) == before]
    after_df = df[df["scenario"].fillna("").astype(str) == after]
    if before_df.empty or after_df.empty:
        return {"error": "Для сравнения нужны измерения в обоих сценариях."}

    before_score = calculate_quality_score(before_df)
    after_score = calculate_quality_score(after_df)
    metrics = []
    for col, label, better in [
        ("signal_percent", "Сигнал, %", "higher"),
        ("download_mbps", "Download, Mbps", "higher"),
        ("upload_mbps", "Upload, Mbps", "higher"),
        ("ping_ms", "Ping, ms", "lower"),
    ]:
        b = _avg(before_df, col)
        a = _avg(after_df, col)
        delta = None if b is None or a is None else round(a - b, 2)
        improved = None if delta is None else (delta > 0 if better == "higher" else delta < 0)
        metrics.append({"Показатель": label, "До": b, "После": a, "Разница": delta, "Улучшение": improved})
    return {
        "before_score": before_score,
        "after_score": after_score,
        "score_delta": after_score["score"] - before_score["score"],
        "metrics": pd.DataFrame(metrics),
    }
