from __future__ import annotations

import os
import platform
import socket
import time
import uuid
from datetime import datetime

import psutil
import requests


SERVER = os.getenv("SYS_SCAN_SERVER", "http://192.168.67.166:8787").rstrip("/")
INGEST = f"{SERVER}/ingest"


def sys_snapshot() -> dict:
    mem = psutil.virtual_memory()
    disk = psutil.disk_usage("/")
    cpu = psutil.cpu_percent(interval=0.3)
    uptime = int(time.time() - psutil.boot_time())

    # Basic IP list (best effort)
    ips = []
    for iface, addrs in psutil.net_if_addrs().items():
        for a in addrs:
            if getattr(a, "family", None) and str(a.family).endswith("AF_INET"):
                ips.append({"iface": iface, "ip": a.address})

    return {
        "time": datetime.now().isoformat(timespec="seconds"),
        "hostname": socket.gethostname(),
        "os": f"{platform.system()} {platform.release()}",
        "python": platform.python_version(),
        "uptime_seconds": uptime,
        "cpu_percent": cpu,
        "ram_used": mem.used,
        "ram_total": mem.total,
        "disk_used": disk.used,
        "disk_total": disk.total,
        "ips": ips,
    }


def device_identity() -> dict:
    # Stable per-machine ID stored in a file
    path = os.path.expanduser("~/.sys-scan/device_id")
    os.makedirs(os.path.dirname(path), exist_ok=True)

    if os.path.exists(path):
        device_id = open(path, "r").read().strip()
    else:
        device_id = str(uuid.uuid4())
        open(path, "w").write(device_id)

    return {
        "device_id": device_id,
        "hostname": socket.gethostname(),
        "os": platform.platform(),
        "username": os.getenv("USER") or os.getenv("USERNAME") or "",
    }


def post_report(module: str, data: dict) -> None:
    payload = {
        "module": module,
        "created_at": datetime.now().isoformat(timespec="seconds"),
        "device": device_identity(),
        "data": data,
    }
    r = requests.post(INGEST, json=payload, timeout=6)
    r.raise_for_status()


def main():
    print("sys-scan payload: collecting system info...")
    snap = sys_snapshot()
    print("posting to:", INGEST)
    post_report("system_info", snap)
    print("done. open dashboard:", SERVER)


if __name__ == "__main__":
    main()
