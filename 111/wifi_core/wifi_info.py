from __future__ import annotations

import platform
import re
import shutil
import subprocess
from typing import List, Optional, Tuple

from .models import WifiSnapshot


def run_cmd(cmd: List[str], timeout: int = 15) -> Tuple[int, str, str]:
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
    except FileNotFoundError:
        return 127, "", f"Command not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", f"Command timeout: {' '.join(cmd)}"
    except Exception as exc:  # pragma: no cover
        return 1, "", str(exc)


def first_match(text: str, patterns: List[str]) -> str:
    for pattern in patterns:
        match = re.search(pattern, text, flags=re.IGNORECASE | re.MULTILINE)
        if match:
            return match.group(1).strip()
    return ""


def parse_float(value: str) -> Optional[float]:
    if not value:
        return None
    value = value.replace(",", ".")
    match = re.search(r"-?\d+(?:\.\d+)?", value)
    return float(match.group(0)) if match else None


def dbm_to_percent(dbm: Optional[float]) -> Optional[float]:
    if dbm is None:
        return None
    # Common approximation: -100 dBm is near unusable, -50 dBm is very strong.
    return round(max(0.0, min(100.0, 2 * (dbm + 100))), 1)


def get_wifi_info() -> WifiSnapshot:
    system = platform.system().lower()
    if system == "windows":
        return get_wifi_info_windows()
    if system == "linux":
        return get_wifi_info_linux()
    if system == "darwin":
        return get_wifi_info_macos()
    return WifiSnapshot(error=f"Unsupported OS for detailed Wi-Fi info: {platform.system()}")


def get_wifi_info_windows() -> WifiSnapshot:
    code, out, err = run_cmd(["netsh", "wlan", "show", "interfaces"], timeout=20)
    if code != 0:
        return WifiSnapshot(error=err or out or "netsh failed")

    state = first_match(out, [r"^\s*State\s*:\s*(.+)$", r"^\s*Состояние\s*:\s*(.+)$"])
    connected = bool(re.search(r"connected|подключ", state, re.IGNORECASE))

    # Avoid matching BSSID when parsing SSID: line must begin with SSID and not BSSID.
    ssid = first_match(out, [r"^\s*SSID\s*:\s*(.+)$"])
    bssid = first_match(out, [r"^\s*BSSID\s*:\s*(.+)$"])
    signal_raw = first_match(out, [r"^\s*Signal\s*:\s*(.+)$", r"^\s*Сигнал\s*:\s*(.+)$"])
    rx_raw = first_match(out, [r"^\s*Receive rate.*?:\s*(.+)$", r"^\s*Скорость приема.*?:\s*(.+)$"])
    tx_raw = first_match(out, [r"^\s*Transmit rate.*?:\s*(.+)$", r"^\s*Скорость передачи.*?:\s*(.+)$"])

    signal_percent = parse_float(signal_raw)
    rx = parse_float(rx_raw)
    tx = parse_float(tx_raw)

    return WifiSnapshot(
        connected=connected,
        ssid=ssid if connected else "",
        bssid=bssid if connected else "",
        signal_percent=signal_percent,
        rx_rate_mbps=rx,
        tx_rate_mbps=tx,
        link_speed_mbps=rx or tx,
    )


def _linux_wifi_interface() -> str:
    if shutil.which("iw"):
        code, out, _ = run_cmd(["iw", "dev"], timeout=10)
        if code == 0:
            iface = first_match(out, [r"Interface\s+(\S+)"])
            if iface:
                return iface
    if shutil.which("nmcli"):
        code, out, _ = run_cmd(["nmcli", "-t", "-f", "DEVICE,TYPE", "device"], timeout=10)
        if code == 0:
            for line in out.splitlines():
                parts = line.split(":")
                if len(parts) >= 2 and parts[1] == "wifi":
                    return parts[0]
    return ""


def get_wifi_info_linux() -> WifiSnapshot:
    iface = _linux_wifi_interface()
    if not iface:
        return WifiSnapshot(error="Wi-Fi interface not found. This is normal on Streamlit Cloud/VPS because the app runs on a remote server without the user Wi-Fi adapter. Enable cloud demo mode or run locally for real Wi-Fi diagnostics.")

    if shutil.which("iw"):
        code, out, err = run_cmd(["iw", "dev", iface, "link"], timeout=10)
        if code == 0 and "Not connected" not in out:
            ssid = first_match(out, [r"SSID:\s*(.+)"])
            bssid = first_match(out, [r"Connected to\s+([0-9A-Fa-f:]{17})"])
            signal_dbm = parse_float(first_match(out, [r"signal:\s*(-?\d+(?:\.\d+)?)\s*dBm"]))
            tx_rate = parse_float(first_match(out, [r"tx bitrate:\s*(\d+(?:\.\d+)?)\s*MBit/s"]))
            rx_rate = parse_float(first_match(out, [r"rx bitrate:\s*(\d+(?:\.\d+)?)\s*MBit/s"]))
            return WifiSnapshot(
                connected=True,
                ssid=ssid,
                bssid=bssid,
                signal_dbm=signal_dbm,
                signal_percent=dbm_to_percent(signal_dbm),
                rx_rate_mbps=rx_rate,
                tx_rate_mbps=tx_rate,
                link_speed_mbps=tx_rate or rx_rate,
            )

    if shutil.which("nmcli"):
        code, out, err = run_cmd(["nmcli", "-t", "-f", "ACTIVE,SSID,BSSID,SIGNAL,RATE", "dev", "wifi"], timeout=15)
        if code == 0:
            for line in out.splitlines():
                # nmcli escapes colons in BSSID with backslash. Keep parsing tolerant.
                if line.startswith("yes:"):
                    parts = re.split(r"(?<!\\):", line)
                    ssid = parts[1].replace("\\:", ":") if len(parts) > 1 else ""
                    bssid = parts[2].replace("\\:", ":") if len(parts) > 2 else ""
                    signal = parse_float(parts[3]) if len(parts) > 3 else None
                    rate = parse_float(parts[4]) if len(parts) > 4 else None
                    return WifiSnapshot(
                        connected=True,
                        ssid=ssid,
                        bssid=bssid,
                        signal_percent=signal,
                        link_speed_mbps=rate,
                    )
    return WifiSnapshot(connected=False, error="Wi-Fi is disconnected or detailed info is unavailable.")


def get_wifi_info_macos() -> WifiSnapshot:
    airport_candidates = [
        "/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport",
        "/System/Library/PrivateFrameworks/Apple80211.framework/Versions/A/Resources/airport",
    ]
    airport = next((p for p in airport_candidates if shutil.which(p) or __import__("os").path.exists(p)), "")
    if not airport:
        return WifiSnapshot(error="airport utility not found on this macOS version.")

    code, out, err = run_cmd([airport, "-I"], timeout=10)
    if code != 0:
        return WifiSnapshot(error=err or out or "airport failed")

    ssid = first_match(out, [r"^\s*SSID:\s*(.+)$"])
    bssid = first_match(out, [r"^\s*BSSID:\s*(.+)$"])
    signal_dbm = parse_float(first_match(out, [r"^\s*agrCtlRSSI:\s*(-?\d+)"]))
    tx_rate = parse_float(first_match(out, [r"^\s*lastTxRate:\s*(\d+(?:\.\d+)?)"]))
    return WifiSnapshot(
        connected=bool(ssid),
        ssid=ssid,
        bssid=bssid,
        signal_dbm=signal_dbm,
        signal_percent=dbm_to_percent(signal_dbm),
        tx_rate_mbps=tx_rate,
        link_speed_mbps=tx_rate,
    )
