"""Local authorized IPv4 flow telemetry.
No payload storage or automatic blocking.
"""

import time
import threading
import sqlite3
import json

from pathlib import Path
from collections import deque

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from scapy.all import (
    AsyncSniffer, IP, TCP, UDP, conf
)

from backend.ai_engine import classify_flow
from backend.geolocation import lookup_ip
from backend.alerts import create_alert

router = APIRouter(prefix='/api/live')
lock = threading.RLock()
flows = {}
recent = deque(maxlen=200)
sniffer = None
worker = None
stop_event = threading.Event()
packets = 0
error = ''

detection_threshold = 0.5

stats = {
    "analyzed": 0,
    "normal": 0,
    "suspicious": 0,
    "critical": 0,
    "high": 0,
    "medium": 0,
    "unclassified": 0
}
DB = Path(__file__).resolve().parent / 'live_flows.db'

def save(row):
    with sqlite3.connect(DB) as db:
        db.execute('CREATE TABLE IF NOT EXISTS flows (id INTEGER PRIMARY KEY, event TEXT NOT NULL)')
        db.execute('INSERT INTO flows(event) VALUES (?)', (json.dumps(row),))
        db.execute('DELETE FROM flows WHERE id <= (SELECT max(id)-10000 FROM flows)')

def packet(p):
    global packets
    if IP not in p: return
    ip = p[IP]
    if TCP in p: a,b = int(p[TCP].sport),int(p[TCP].dport)
    elif UDP in p: a,b = int(p[UDP].sport),int(p[UDP].dport)
    else: return
    key = (ip.src,a,ip.dst,b,int(ip.proto))
    rev = (ip.dst,b,ip.src,a,int(ip.proto))
    now = time.monotonic()
    packet_time = float(p.time)
    with lock:
        packets += 1
        if rev in flows: key, direction = rev, 'd'
        else: direction = 's'
        if key not in flows:
            if len(flows)>=10000: return
            flows[key] = dict(
                                first=now,
                                last=now,
                                first_packet=packet_time,
                                last_packet=packet_time,
                                spkts=0,
                                dpkts=0,
                                sbytes=0,
                                dbytes=0
                    )
        f = flows[key]
        f["last"] = now

        f["first_packet"] = min(
             f["first_packet"], packet_time
        )

        f["last_packet"] = max(
            f["last_packet"], packet_time
    )
        f[direction+'pkts']+=1; f[direction+'bytes']+=int(ip.len or len(ip))


def flush(all_flows=False):

    now = time.monotonic()

    with lock:

        keys = [
            k for k, f in flows.items()
            if all_flows
            or now - f["last"] >= 5
            or now - f["first"] >= 30
        ]

        batch = [
            (k, flows.pop(k))
            for k in keys
        ]

        threshold = detection_threshold

    for k, f in batch:

        dur = max(
            0,
            f["last_packet"] - f["first_packet"]
        )

        n = f["spkts"] + f["dpkts"]

        features = {
            "dur": dur,
            "spkts": f["spkts"],
            "dpkts": f["dpkts"],
            "sbytes": f["sbytes"],
            "dbytes": f["dbytes"],
            "rate": (n - 1) / dur if dur > 0 else 0
        }

        row = {
            "src_ip": k[0],
            "src_port": k[1],
            "dst_ip": k[2],
            "dst_port": k[3],
            "protocol": k[4],
            "timestamp": time.time(),
            "features": features,
            "status": "Unclassified",
            "score": None,
            "severity": "Unknown",
            "experimental": True
        }

        try:

            result = classify_flow(
                features,
                threshold
            )

            row.update(result)

        except Exception as exc:

            row["classification_error"] = str(exc)

                # ======================================
        # V4.2 AUTOMATIC IP GEOLOCATION
        # ======================================

        try:
            row["source_geo"] = lookup_ip(
                row["src_ip"]
            )

            row["destination_geo"] = lookup_ip(
                row["dst_ip"]
            )

        except Exception as exc:
            row["geo_error"] = str(exc)
            
                # ======================================
        # V4.3 AUTOMATIC SECURITY ALERTS
        # ======================================

        if row["status"] == "Suspicious":

            try:

                row["alert_id"] = create_alert(row)

            except Exception as exc:

                row["alert_error"] = str(exc)

        save(row)

    

        with lock:

            if row["status"] == "Unclassified":

                stats["unclassified"] += 1

            else:

                stats["analyzed"] += 1

                if row["status"] == "Suspicious":

                    stats["suspicious"] += 1

                    severity = row["severity"].lower()

                    stats[severity] += 1

                else:

                    stats["normal"] += 1

            recent.appendleft(row)

def loop():
    global error
    try:
        while not stop_event.wait(1): flush()
        flush(True)
    except Exception as exc: error=str(exc)

class Start(BaseModel):
    interface: str
    authorized: bool=False

@router.get('/interfaces')
def interfaces():
    return [{'id':str(i.network_name),'name':str(i.description)} for i in conf.ifaces.values()]

@router.post('/start')
def start(req:Start):
    global sniffer,worker,packets,error
    if not req.authorized: raise HTTPException(400,'Authorization confirmation required')
    with lock:
        if sniffer is not None: raise HTTPException(409,'Stop existing capture first')
        iface=next((i for i in conf.ifaces.values() if str(i.network_name)==req.interface),None)
        if iface is None: raise HTTPException(400,'Unknown interface')
        flows.clear(); recent.clear(); packets=0; error=''; stop_event.clear()
        for name in stats:
            stats[name] = 0
        try:
            sniffer=AsyncSniffer(iface=iface,store=False,prn=packet,promisc=False)
            sniffer.start()
            worker=threading.Thread(target=loop,daemon=True); worker.start()
        except Exception as exc:
            sniffer=None; raise HTTPException(500,str(exc))
    return {'status':'starting'}

@router.post('/stop')
def stop():
    global sniffer,worker,error
    if sniffer is not None:
        try:
            if sniffer.running: sniffer.stop()
        except Exception as exc: error=str(exc)
        stop_event.set()
        if worker: worker.join(timeout=10)
        sniffer=None; worker=None
    return {'status':'stopped'}


@router.get("/status")
def status():

    with lock:

        return {
            "running": bool(
                sniffer and sniffer.running
            ),
            "packets": packets,
            "active_flows": len(flows),
            "flows": list(recent),
            "error": error or str(
                getattr(sniffer, "exception", "") or ""
            ),
            "classification":
                "Experimental live AI detection",
            "threshold": detection_threshold,
            "stats": dict(stats)
        }




class ThresholdRequest(BaseModel):
    threshold: float


@router.post("/threshold")
def set_threshold(req: ThresholdRequest):

    global detection_threshold

    if not 0.1 <= req.threshold <= 0.95:

        raise HTTPException(
            400,
            "Threshold must be between 0.1 and 0.95"
        )

    with lock:

        detection_threshold = req.threshold

    return {
        "threshold": detection_threshold
    }
