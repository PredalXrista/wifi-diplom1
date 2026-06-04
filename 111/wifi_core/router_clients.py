from __future__ import annotations

import json
import re
import subprocess
from dataclasses import dataclass
from typing import Any, Iterable, Optional

import requests

from .models import RouterClientsResult


MAC_RE = re.compile(r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}")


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


def count_clients_from_arp() -> RouterClientsResult:
    """
    Fallback method. It does not show all router clients; it counts unique MACs visible
    in the local ARP/neighbor cache of the monitoring device.
    """
    code, out, err = _run(["arp", "-a"], timeout=8)
    if code != 0:
        return RouterClientsResult(error=err or "arp -a failed")
    macs = set(m.group(0).replace("-", ":").lower() for m in MAC_RE.finditer(out))
    # Remove all-zero and broadcast addresses.
    macs = {m for m in macs if m not in {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"}}
    return RouterClientsResult(clients_count=len(macs), clients_source="local ARP cache")


def _extract_count_from_json(data: Any) -> Optional[int]:
    if isinstance(data, list):
        return len(data)
    if isinstance(data, dict):
        for key in ["clients", "devices", "hosts", "leases", "stations", "data"]:
            value = data.get(key)
            if isinstance(value, list):
                return len(value)
            if isinstance(value, dict):
                return len(value)
        if "count" in data and isinstance(data["count"], int):
            return int(data["count"])
    return None


def count_clients_from_http_json(
    url: str,
    token: str = "",
    username: str = "",
    password: str = "",
    timeout: int = 8,
) -> RouterClientsResult:
    headers = {}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    auth = (username, password) if username or password else None
    try:
        response = requests.get(url, headers=headers, auth=auth, timeout=timeout)
        response.raise_for_status()
        data = response.json()
        count = _extract_count_from_json(data)
        if count is None:
            return RouterClientsResult(error="JSON received, but client list/count was not found")
        return RouterClientsResult(clients_count=count, clients_source=f"router API: {url}")
    except Exception as exc:
        return RouterClientsResult(error=f"router HTTP JSON error: {exc}")


def get_router_clients_count(
    mode: str = "disabled",
    url: str = "",
    token: str = "",
    username: str = "",
    password: str = "",
) -> RouterClientsResult:
    mode = (mode or "disabled").lower()
    if mode == "disabled":
        return RouterClientsResult()
    if mode == "arp":
        return count_clients_from_arp()
    if mode == "http-json":
        if not url:
            return RouterClientsResult(error="Router API URL is empty")
        return count_clients_from_http_json(url=url, token=token, username=username, password=password)
    return RouterClientsResult(error=f"Unknown router clients mode: {mode}")
