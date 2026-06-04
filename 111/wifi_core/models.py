from __future__ import annotations

from dataclasses import dataclass, asdict
from datetime import datetime
from typing import Optional, Dict, Any


def now_iso() -> str:
    return datetime.now().replace(microsecond=0).isoformat()


@dataclass
class WifiSnapshot:
    connected: bool = False
    ssid: str = ""
    bssid: str = ""
    signal_percent: Optional[float] = None
    signal_dbm: Optional[float] = None
    rx_rate_mbps: Optional[float] = None
    tx_rate_mbps: Optional[float] = None
    link_speed_mbps: Optional[float] = None
    error: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SpeedResult:
    download_mbps: Optional[float] = None
    upload_mbps: Optional[float] = None
    ping_ms: Optional[float] = None
    speedtest_server: str = ""
    error: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class RouterClientsResult:
    clients_count: Optional[int] = None
    clients_source: str = ""
    error: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Measurement:
    timestamp: str
    os_name: str
    connected: bool
    ssid: str = ""
    bssid: str = ""
    signal_percent: Optional[float] = None
    signal_dbm: Optional[float] = None
    rx_rate_mbps: Optional[float] = None
    tx_rate_mbps: Optional[float] = None
    link_speed_mbps: Optional[float] = None
    download_mbps: Optional[float] = None
    upload_mbps: Optional[float] = None
    ping_ms: Optional[float] = None
    speedtest_server: str = ""
    connection_event: bool = False
    connection_count: int = 0
    clients_count: Optional[int] = None
    clients_source: str = ""
    errors: str = ""
    location: str = ""
    scenario: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
