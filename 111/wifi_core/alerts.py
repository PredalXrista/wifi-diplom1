from __future__ import annotations

from typing import Any, Dict, List, Optional

try:
    from plyer import notification
except Exception:  # pragma: no cover
    notification = None

from .models import Measurement


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and value == value


def evaluate_thresholds(measurement: Measurement, thresholds: Dict[str, Any]) -> List[Dict[str, str]]:
    alerts: List[Dict[str, str]] = []

    def add(alert_type: str, message: str, severity: str = "warning") -> None:
        alerts.append({"type": alert_type, "message": message, "severity": severity})

    if thresholds.get("alert_on_disconnect", True) and not measurement.connected:
        add("disconnect", "Устройство не подключено к Wi-Fi", "critical")

    min_download = thresholds.get("min_download_mbps")
    if _is_number(min_download) and _is_number(measurement.download_mbps) and measurement.download_mbps < float(min_download):
        add("download", f"Скорость загрузки ниже порога: {measurement.download_mbps} Mbps < {min_download} Mbps")

    min_upload = thresholds.get("min_upload_mbps")
    if _is_number(min_upload) and _is_number(measurement.upload_mbps) and measurement.upload_mbps < float(min_upload):
        add("upload", f"Скорость отдачи ниже порога: {measurement.upload_mbps} Mbps < {min_upload} Mbps")

    max_ping = thresholds.get("max_ping_ms")
    if _is_number(max_ping) and _is_number(measurement.ping_ms) and measurement.ping_ms > float(max_ping):
        add("ping", f"Ping выше порога: {measurement.ping_ms} ms > {max_ping} ms")

    min_signal = thresholds.get("min_signal_percent")
    if _is_number(min_signal) and _is_number(measurement.signal_percent) and measurement.signal_percent < float(min_signal):
        add("signal", f"Сигнал Wi-Fi ниже порога: {measurement.signal_percent}% < {min_signal}%")

    return alerts


def show_desktop_notification(title: str, message: str) -> bool:
    if notification is None:
        return False
    try:
        notification.notify(title=title, message=message, timeout=8)
        return True
    except Exception:
        return False
