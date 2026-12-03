SentinelAI V4 telemetry patch
Copy backend/live.py and frontend/src/LiveMonitor.jsx into existing project. Do not replace App.jsx or styles.css.
Install scapy in existing virtual environment and install Npcap.
Append to backend/main.py:
from backend.live import router as live_router, stop as stop_live
app.include_router(live_router)
app.add_event_handler('shutdown', stop_live)
In App.jsx add import LiveMonitor from './LiveMonitor';
Find the Network page expression and replace its paragraph with <LiveMonitor/> while keeping {map}.
Run existing backend and frontend. Select Network, choose authorized interface, confirm authorization, start capture. Stop when finished.
This patch uses HTTP polling, not WebSockets. No live AI classification until feature semantics are validated. First observed direction is source; IP-layer bytes, monotonic arrival time, 5s idle and 30s active windows. Candidate rate is (packets-1)/duration. These may differ from training extractor. IPv4 TCP/UDP only. SQLite stores last 10000 completed flows, including IP metadata. Keep DB private. Add backend/live_flows.db to .gitignore. Localhost only; no authentication. No automatic IP geolocation.
