sys-scan-server

LAN collector + dashboard for sys-scan.

Features:
- /ingest receives JSON reports
- SQLite storage
- Dashboard:
  - auto-refresh
  - devices list
  - device page with sparklines
  - pretty report rendering for system_info
  - change detection vs previous report
- Payload hosting:
  - /payload/manifest.json
  - /payload/sys_scan_payload.py

Run (manual):
1) python3 -m venv .venv
2) source .venv/bin/activate
3) pip install -r requirements.txt
4) export SYS_SCAN_DB=/root/sys-scan-server/sys_scan.db
5) uvicorn app.server:app --host 0.0.0.0 --port 8787

Open:
- http://192.168.67.166:8787/
