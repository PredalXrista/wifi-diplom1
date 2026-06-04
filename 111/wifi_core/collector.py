from __future__ import annotations

import math
import platform
import random
from pathlib import Path
from typing import Any, Dict, Optional

from .alerts import evaluate_thresholds, show_desktop_notification
from .database import get_int_state, get_state, insert_alert, insert_measurement, set_state
from .models import Measurement, RouterClientsResult, SpeedResult, WifiSnapshot, now_iso
from .router_clients import get_router_clients_count
from .yandex_internetometer import run_yandex_internetometer
from .wifi_info import get_wifi_info


def _combine_errors(*parts: str) -> str:
    return " | ".join([p for p in parts if p])


def _update_connection_counter(db_path: str | Path, connected: bool, ssid: str, bssid: str) -> tuple[bool, int]:
    last_connected = get_state(db_path, "last_connected", "0") == "1"
    last_ssid = get_state(db_path, "last_ssid", "") or ""
    last_bssid = get_state(db_path, "last_bssid", "") or ""
    count = get_int_state(db_path, "connection_count", 0)

    connection_event = False
    if connected:
        if (not last_connected) or (ssid and ssid != last_ssid) or (bssid and bssid != last_bssid):
            count += 1
            connection_event = True

    set_state(db_path, "last_connected", "1" if connected else "0")
    set_state(db_path, "last_ssid", ssid or "")
    set_state(db_path, "last_bssid", bssid or "")
    set_state(db_path, "connection_count", count)
    return connection_event, count


def _demo_values() -> tuple[WifiSnapshot, SpeedResult, RouterClientsResult]:
    """Generate realistic demo values for cloud deployments where no Wi-Fi adapter exists.

    Streamlit Cloud and other remote hosting platforms run the app on a server,
    not on the user's laptop. Such servers normally do not have a Wi-Fi
    interface, so real local Wi-Fi diagnostics are impossible there. Demo mode
    keeps the interface, analytics, charts, reports, parental control UI and
    filters usable online.
    """
    t = random.random() * 100
    signal = round(max(35.0, min(96.0, 72 + 12 * math.sin(t))), 1)
    download = round(max(10.0, 58 + 14 * math.sin(t / 2) + random.uniform(-5, 5)), 2)
    upload = round(max(4.0, 18 + 5 * math.cos(t / 2) + random.uniform(-2, 2)), 2)
    ping = round(max(8.0, 28 + 10 * math.sin(t / 3) + random.uniform(-4, 4)), 1)
    wifi = WifiSnapshot(
        connected=True,
        ssid="Demo_WiFi",
        bssid="00:11:22:33:44:55",
        signal_percent=signal,
        signal_dbm=round((signal / 2) - 100, 1),
        rx_rate_mbps=150.0,
        tx_rate_mbps=150.0,
        link_speed_mbps=150.0,
    )
    speed = SpeedResult(
        download_mbps=download,
        upload_mbps=upload,
        ping_ms=ping,
        speedtest_server="Demo server",
    )
    router = RouterClientsResult(
        clients_count=random.randint(3, 9),
        clients_source="demo",
    )
    return wifi, speed, router


def collect_sample(
    db_path: str | Path,
    skip_speed_check: bool = False,
    skip_upload: bool = False,
    yandex_timeout: int = 240,
    yandex_headless: bool = True,
    yandex_url: str = "",
    thresholds: Optional[Dict[str, Any]] = None,
    router_mode: str = "disabled",
    router_url: str = "",
    router_token: str = "",
    router_username: str = "",
    router_password: str = "",
    notify_desktop: bool = False,
    demo_mode: bool = False,
    location: str = "",
    scenario: str = "",
) -> Measurement:
    if demo_mode:
        wifi, speed, router = _demo_values()
    else:
        wifi = get_wifi_info()

        if skip_speed_check or not wifi.connected:
            speed = None
        else:
            speed = run_yandex_internetometer(timeout=yandex_timeout, headless=yandex_headless, url=yandex_url or None)

        router = get_router_clients_count(
            mode=router_mode,
            url=router_url,
            token=router_token,
            username=router_username,
            password=router_password,
        )

    connection_event, connection_count = _update_connection_counter(
        db_path=db_path,
        connected=wifi.connected,
        ssid=wifi.ssid,
        bssid=wifi.bssid,
    )

    errors = _combine_errors(
        wifi.error,
        speed.error if speed else "",
        router.error,
    )

    measurement = Measurement(
        timestamp=now_iso(),
        os_name=platform.system(),
        connected=wifi.connected,
        ssid=wifi.ssid,
        bssid=wifi.bssid,
        signal_percent=wifi.signal_percent,
        signal_dbm=wifi.signal_dbm,
        rx_rate_mbps=wifi.rx_rate_mbps,
        tx_rate_mbps=wifi.tx_rate_mbps,
        link_speed_mbps=wifi.link_speed_mbps,
        download_mbps=speed.download_mbps if speed else None,
        upload_mbps=speed.upload_mbps if speed else None,
        ping_ms=speed.ping_ms if speed else None,
        speedtest_server=speed.speedtest_server if speed else "",
        connection_event=connection_event,
        connection_count=connection_count,
        clients_count=router.clients_count,
        clients_source=router.clients_source,
        errors=errors,
        location=location.strip(),
        scenario=scenario.strip(),
    )

    measurement_id = insert_measurement(db_path, measurement)

    thresholds = thresholds or {}
    for alert in evaluate_thresholds(measurement, thresholds):
        insert_alert(
            db_path,
            severity=alert["severity"],
            alert_type=alert["type"],
            message=alert["message"],
            measurement_id=measurement_id,
        )
        if notify_desktop:
            show_desktop_notification("Wi-Fi Monitor", alert["message"])

    return measurement
