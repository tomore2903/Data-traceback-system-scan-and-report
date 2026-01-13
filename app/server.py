from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Optional, Tuple, List

from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import HTMLResponse, FileResponse
from fastapi.templating import Jinja2Templates

DB_PATH = os.getenv("SYS_SCAN_DB", "sys_scan.db")

BASE_DIR = Path(__file__).resolve().parent
PAYLOAD_DIR = BASE_DIR / "payload"
PAYLOAD_FILE = PAYLOAD_DIR / "sys_scan_payload.py"

app = FastAPI(title="sys-scan collector (no-auth)")
templates = Jinja2Templates(directory="app/templates")


def db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    conn = db()
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            received_at TEXT NOT NULL,
            client_ip TEXT NOT NULL,
            module TEXT NOT NULL,
            created_at TEXT NOT NULL,
            payload_json TEXT NOT NULL
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_reports_received ON reports(received_at)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_reports_module ON reports(module)")
    conn.commit()
    conn.close()


def ensure_columns() -> None:
    conn = db()
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(reports)").fetchall()}

    def add(col: str, typ: str) -> None:
        if col not in cols:
            conn.execute(f"ALTER TABLE reports ADD COLUMN {col} {typ}")

    add("device_id", "TEXT")
    add("hostname", "TEXT")
    add("os", "TEXT")
    add("username", "TEXT")

    conn.execute("CREATE INDEX IF NOT EXISTS idx_reports_device_id ON reports(device_id)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_reports_hostname ON reports(hostname)")
    conn.commit()
    conn.close()


init_db()
ensure_columns()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 256), b""):
            h.update(chunk)
    return h.hexdigest()


def human_bytes(n: int) -> str:
    n = float(n)
    for unit in ["B", "KB", "MB", "GB", "TB", "PB"]:
        if n < 1024.0:
            return f"{n:.2f} {unit}"
        n /= 1024.0
    return f"{n:.2f} EB"


def human_uptime(seconds: int) -> str:
    s = int(seconds)
    d, s = divmod(s, 86400)
    h, s = divmod(s, 3600)
    m, s = divmod(s, 60)
    parts = []
    if d: parts.append(f"{d}d")
    if h: parts.append(f"{h}h")
    if m: parts.append(f"{m}m")
    parts.append(f"{s}s")
    return " ".join(parts)


def level_for_pct(pct: float) -> Tuple[str, str, str]:
    # returns (class, color, note)
    if pct >= 90:
        return ("bad", "#ff6b6b", "High")
    if pct >= 75:
        return ("warn", "#f4b942", "Elevated")
    return ("good", "#3ad17a", "Normal")


def device_key(device_id: str, client_ip: str) -> str:
    # Prefer device_id; fallback to client_ip
    return device_id if device_id else f"ip:{client_ip}"


def svg_sparkline(values: List[float]) -> str:
    # Minimal SVG polyline sparkline (0-100 scale if pct; we just normalize to min/max)
    if not values:
        return "<svg viewBox='0 0 100 40' preserveAspectRatio='none'></svg>"

    n = len(values)
    vmin = min(values)
    vmax = max(values)
    if vmax == vmin:
        vmax = vmin + 1.0

    pts = []
    for i, v in enumerate(values):
        x = (i / max(1, n - 1)) * 100.0
        y = 38.0 - ((v - vmin) / (vmax - vmin)) * 34.0
        pts.append(f"{x:.2f},{y:.2f}")

    return (
        "<svg viewBox='0 0 100 40' preserveAspectRatio='none'>"
        "<polyline fill='none' stroke='#0b57d0' stroke-width='1.5' points='"
        + " ".join(pts)
        + "'/>"
        "</svg>"
    )


# -----------------------
# Payload hosting
# -----------------------
@app.get("/payload/manifest.json")
def payload_manifest() -> Dict[str, Any]:
    if not PAYLOAD_FILE.exists():
        raise HTTPException(status_code=404, detail="Payload not found")

    st = PAYLOAD_FILE.stat()
    version = datetime.fromtimestamp(st.st_mtime).isoformat(timespec="seconds")
    digest = sha256_file(PAYLOAD_FILE)
    size = st.st_size

    return {
        "name": "sys_scan_payload.py",
        "version": version,
        "sha256": digest,
        "size": size,
        "path": "/payload/sys_scan_payload.py",
    }


@app.get("/payload/sys_scan_payload.py")
def payload_file() -> FileResponse:
    if not PAYLOAD_FILE.exists():
        raise HTTPException(status_code=404, detail="Payload not found")
    return FileResponse(str(PAYLOAD_FILE), media_type="text/x-python", filename="sys_scan_payload.py")


# -----------------------
# Ingest
# -----------------------
@app.post("/ingest")
async def ingest(request: Request) -> Dict[str, Any]:
    client_ip = request.client.host if request.client else "unknown"

    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Body must be JSON")

    module = str(body.get("module") or "unknown")
    created_at = str(body.get("created_at") or "")
    data = body.get("data")

    if not created_at or data is None:
        raise HTTPException(status_code=400, detail="Missing fields: module/created_at/data")

    device = body.get("device") or {}
    device_id = str(device.get("device_id") or "")
    hostname = str(device.get("hostname") or "")
    os_name = str(device.get("os") or "")
    username = str(device.get("username") or "")

    received_at = datetime.now().isoformat(timespec="seconds")
    payload_json = json.dumps(body, indent=2)

    conn = db()
    conn.execute(
        """
        INSERT INTO reports
        (received_at, client_ip, module, created_at, payload_json, device_id, hostname, os, username)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (received_at, client_ip, module, created_at, payload_json, device_id, hostname, os_name, username),
    )
    conn.commit()
    conn.close()

    return {"ok": True, "received_at": received_at}


# -----------------------
# Dashboard index
# -----------------------
@app.get("/", response_class=HTMLResponse)
def index(request: Request) -> HTMLResponse:
    conn = db()

    devices_raw = conn.execute(
        """
        SELECT
          COALESCE(device_id, '') AS device_id,
          COALESCE(hostname, client_ip) AS display_name,
          client_ip AS client_ip,
          MAX(received_at) AS last_seen,
          COUNT(*) AS report_count
        FROM reports
        GROUP BY COALESCE(device_id, client_ip)
        ORDER BY last_seen DESC
        LIMIT 200
        """
    ).fetchall()

    devices = []
    for d in devices_raw:
        dk = device_key(d["device_id"], d["client_ip"])
        devices.append(
            {
                "device_key": dk,
                "display_name": d["display_name"],
                "last_seen": d["last_seen"],
                "report_count": d["report_count"],
            }
        )

    rows = conn.execute(
        """
        SELECT id, received_at, client_ip, module, created_at,
               COALESCE(hostname, '') AS hostname,
               COALESCE(device_id, '') AS device_id
        FROM reports
        ORDER BY id DESC
        LIMIT 200
        """
    ).fetchall()

    conn.close()
    return templates.TemplateResponse("index.html", {"request": request, "rows": rows, "devices": devices})


# -----------------------
# Device page
# -----------------------
@app.get("/device/{device_key_in}", response_class=HTMLResponse)
def device_page(request: Request, device_key_in: str) -> HTMLResponse:
    conn = db()

    # Determine whether it's device_id or ip fallback
    if device_key_in.startswith("ip:"):
        ip = device_key_in.split(":", 1)[1]
        where = "client_ip = ? AND (device_id IS NULL OR device_id = '')"
        param = (ip,)
        name_row = conn.execute(
            "SELECT COALESCE(hostname, client_ip) AS name FROM reports WHERE client_ip=? ORDER BY id DESC LIMIT 1",
            (ip,),
        ).fetchone()
        device_name = (name_row["name"] if name_row else ip)
    else:
        where = "device_id = ?"
        param = (device_key_in,)
        name_row = conn.execute(
            "SELECT COALESCE(hostname, client_ip) AS name FROM reports WHERE device_id=? ORDER BY id DESC LIMIT 1",
            (device_key_in,),
        ).fetchone()
        device_name = (name_row["name"] if name_row else device_key_in)

    reports = conn.execute(
        f"""
        SELECT id, received_at, module, payload_json
        FROM reports
        WHERE {where}
        ORDER BY id DESC
        LIMIT 50
        """,
        param,
    ).fetchall()

    # Build charts from last N system_info reports
    cpu_vals: List[float] = []
    ram_vals: List[float] = []
    disk_vals: List[float] = []
    up_vals: List[float] = []

    for r in reports:
        if r["module"] != "system_info":
            continue
        try:
            body = json.loads(r["payload_json"])
            data = body.get("data") or {}
            cpu = float(data.get("cpu_percent") or 0.0)
            ram_used = float(data.get("ram_used") or 0.0)
            ram_total = float(data.get("ram_total") or 1.0)
            disk_used = float(data.get("disk_used") or 0.0)
            disk_total = float(data.get("disk_total") or 1.0)
            up = float(data.get("uptime_seconds") or 0.0)

            cpu_vals.append(cpu)
            ram_vals.append((ram_used / ram_total) * 100.0)
            disk_vals.append((disk_used / disk_total) * 100.0)
            up_vals.append(up / 3600.0)
        except Exception:
            pass

    # Reverse to show oldest->newest left->right
    cpu_vals = list(reversed(cpu_vals))[-20:]
    ram_vals = list(reversed(ram_vals))[-20:]
    disk_vals = list(reversed(disk_vals))[-20:]
    up_vals = list(reversed(up_vals))[-20:]

    charts = {
        "n": max(len(cpu_vals), len(ram_vals), len(disk_vals), len(up_vals)),
        "cpu_svg": svg_sparkline(cpu_vals),
        "ram_svg": svg_sparkline(ram_vals),
        "disk_svg": svg_sparkline(disk_vals),
        "up_svg": svg_sparkline(up_vals),
    }

    conn.close()
    return templates.TemplateResponse(
        "device.html",
        {"request": request, "device_key": device_key_in, "device_name": device_name, "reports": reports[:10], "charts": charts},
    )


# -----------------------
# Pretty report + change detection
# -----------------------
@app.get("/report/{report_id}", response_class=HTMLResponse)
def report_view(request: Request, report_id: int) -> HTMLResponse:
    conn = db()
    row = conn.execute(
        """
        SELECT id, received_at, client_ip, module, created_at, payload_json,
               COALESCE(device_id,'') AS device_id,
               COALESCE(hostname,'') AS hostname,
               COALESCE(os,'') AS os,
               COALESCE(username,'') AS username
        FROM reports WHERE id=?
        """,
        (report_id,),
    ).fetchone()

    if not row:
        conn.close()
        raise HTTPException(status_code=404, detail="Not found")

    pretty = None
    diff = None

    try:
        body = json.loads(row["payload_json"])
        if row["module"] == "system_info":
            data = body.get("data") or {}
            device = body.get("device") or {}

            cpu_pct = float(data.get("cpu_percent") or 0.0)
            ram_used = int(data.get("ram_used") or 0)
            ram_total = int(data.get("ram_total") or 1)
            disk_used = int(data.get("disk_used") or 0)
            disk_total = int(data.get("disk_total") or 1)
            uptime_s = int(data.get("uptime_seconds") or 0)

            ram_pct = (ram_used / max(1, ram_total)) * 100.0
            disk_pct = (disk_used / max(1, disk_total)) * 100.0

            cpu_level, cpu_col, cpu_note = level_for_pct(cpu_pct)
            ram_level, ram_col, ram_note = level_for_pct(ram_pct)
            disk_level, disk_col, disk_note = level_for_pct(disk_pct)

            dk = device_key(row["device_id"], row["client_ip"])
            pretty = {
                "device_id": device.get("device_id") or row["device_id"],
                "device_name": device.get("hostname") or row["hostname"] or row["client_ip"],
                "username": device.get("username") or row["username"],
                "os": device.get("os") or row["os"],
                "device_url": f"/device/{dk}",
                "cpu_pct": round(cpu_pct, 1),
                "cpu_col": cpu_col,
                "cpu_note": cpu_note,
                "ram_pct": round(ram_pct, 1),
                "ram_col": ram_col,
                "ram_note": ram_note,
                "ram_used_h": human_bytes(ram_used),
                "ram_total_h": human_bytes(ram_total),
                "disk_pct": round(disk_pct, 1),
                "disk_col": disk_col,
                "disk_note": disk_note,
                "disk_used_h": human_bytes(disk_used),
                "disk_total_h": human_bytes(disk_total),
                "uptime_h": human_uptime(uptime_s),
                "uptime_note": "Reboot detected soon if uptime resets between scans.",
            }

            # Previous system_info for same device_key
            if row["device_id"]:
                prev = conn.execute(
                    """
                    SELECT id, payload_json, created_at
                    FROM reports
                    WHERE device_id=? AND module='system_info' AND id < ?
                    ORDER BY id DESC
                    LIMIT 1
                    """,
                    (row["device_id"], report_id),
                ).fetchone()
            else:
                prev = conn.execute(
                    """
                    SELECT id, payload_json, created_at
                    FROM reports
                    WHERE client_ip=? AND (device_id IS NULL OR device_id='') AND module='system_info' AND id < ?
                    ORDER BY id DESC
                    LIMIT 1
                    """,
                    (row["client_ip"], report_id),
                ).fetchone()

            if prev:
                prev_body = json.loads(prev["payload_json"])
                prev_data = (prev_body.get("data") or {})

                prev_cpu = float(prev_data.get("cpu_percent") or 0.0)
                prev_ram_pct = (float(prev_data.get("ram_used") or 0.0) / max(1.0, float(prev_data.get("ram_total") or 1.0))) * 100.0
                prev_disk_pct = (float(prev_data.get("disk_used") or 0.0) / max(1.0, float(prev_data.get("disk_total") or 1.0))) * 100.0
                prev_uptime = float(prev_data.get("uptime_seconds") or 0.0)

                rows = [
                    {"metric": "CPU %", "prev": f"{prev_cpu:.1f}%", "now": f"{cpu_pct:.1f}%", "delta": f"{(cpu_pct - prev_cpu):+.1f}%"},
                    {"metric": "RAM %", "prev": f"{prev_ram_pct:.1f}%", "now": f"{ram_pct:.1f}%", "delta": f"{(ram_pct - prev_ram_pct):+.1f}%"},
                    {"metric": "Disk %", "prev": f"{prev_disk_pct:.1f}%", "now": f"{disk_pct:.1f}%", "delta": f"{(disk_pct - prev_disk_pct):+.1f}%"},
                    {"metric": "Uptime", "prev": human_uptime(int(prev_uptime)), "now": human_uptime(int(uptime_s)), "delta": f"{(uptime_s - prev_uptime)/60.0:+.1f} min"},
                ]

                alerts = []

                # CPU spike
                if cpu_pct - prev_cpu >= 25:
                    alerts.append({"level": "warn", "text": f"CPU spike: +{cpu_pct - prev_cpu:.1f}% since last scan"})
                if cpu_pct >= 90:
                    alerts.append({"level": "bad", "text": "CPU very high (>=90%)"})

                # RAM creep
                if ram_pct - prev_ram_pct >= 10:
                    alerts.append({"level": "warn", "text": f"RAM increased: +{ram_pct - prev_ram_pct:.1f}% since last scan"})
                if ram_pct >= 90:
                    alerts.append({"level": "bad", "text": "RAM very high (>=90%)"})

                # Disk filling
                if disk_pct - prev_disk_pct >= 2:
                    alerts.append({"level": "warn", "text": f"Disk increased: +{disk_pct - prev_disk_pct:.1f}% since last scan"})
                if disk_pct >= 90:
                    alerts.append({"level": "bad", "text": "Disk very high (>=90%)"})

                # Reboot detection (uptime reset)
                if uptime_s + 300 < prev_uptime:
                    alerts.append({"level": "bad", "text": "Reboot detected (uptime reset)"})

                diff = {"rows": rows, "alerts": alerts}

    except Exception:
        pretty = None
        diff = None

    conn.close()
    return templates.TemplateResponse("report.html", {"request": request, "row": row, "pretty": pretty, "diff": diff})
