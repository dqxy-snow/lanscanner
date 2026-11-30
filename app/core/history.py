"""扫描历史与差异对比（SQLite 持久化）。

每次扫描完成后保存一份快照，保留最近 50 次；支持任意两次快照对比，
找出新增设备、下线设备、MAC/状态变化。
"""
from __future__ import annotations

import sqlite3
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional

KEEP = 50


def _db_path() -> Path:
    if getattr(sys, "frozen", False):
        base = Path(sys.executable).resolve().parent
    else:
        base = Path(__file__).resolve().parent.parent.parent
    data = base / "data"
    data.mkdir(parents=True, exist_ok=True)
    return data / "history.db"


def _conn() -> sqlite3.Connection:
    conn = sqlite3.connect(_db_path())
    conn.row_factory = sqlite3.Row
    return conn


def init() -> None:
    with _conn() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS snapshots (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            targets TEXT,
            host_count INTEGER,
            online_count INTEGER
        )""")
        c.execute("""CREATE TABLE IF NOT EXISTS hosts (
            snapshot_id INTEGER NOT NULL,
            ip TEXT NOT NULL,
            mac TEXT,
            status TEXT,
            vendor TEXT,
            hostname TEXT,
            conflict INTEGER DEFAULT 0
        )""")
        c.execute("CREATE INDEX IF NOT EXISTS idx_hosts_snap ON hosts(snapshot_id)")


def save_snapshot(targets: str, hosts: List[Dict]) -> int:
    init()
    now = time.strftime("%Y-%m-%d %H:%M:%S")
    online = sum(1 for h in hosts if h.get("status") == "在线")
    with _conn() as c:
        cur = c.execute(
            "INSERT INTO snapshots(created_at, targets, host_count, online_count)"
            " VALUES(?,?,?,?)", (now, targets, len(hosts), online))
        sid = cur.lastrowid
        c.executemany(
            "INSERT INTO hosts(snapshot_id, ip, mac, status, vendor, hostname, conflict)"
            " VALUES(?,?,?,?,?,?,?)",
            [(sid, h.get("ip", ""), h.get("mac", ""), h.get("status", ""),
              h.get("vendor", ""), h.get("hostname", ""),
              1 if h.get("conflict") else 0) for h in hosts])
        c.execute("DELETE FROM hosts WHERE snapshot_id NOT IN "
                  "(SELECT id FROM snapshots ORDER BY id DESC LIMIT ?)", (KEEP,))
        c.execute("DELETE FROM snapshots WHERE id NOT IN "
                  "(SELECT id FROM snapshots ORDER BY id DESC LIMIT ?)", (KEEP,))
    return sid


def list_snapshots() -> List[Dict]:
    init()
    with _conn() as c:
        rows = c.execute("SELECT * FROM snapshots ORDER BY id DESC").fetchall()
    return [dict(r) for r in rows]


def get_snapshot(sid: int) -> Optional[Dict]:
    init()
    with _conn() as c:
        snap = c.execute("SELECT * FROM snapshots WHERE id=?", (sid,)).fetchone()
        if snap is None:
            return None
        hosts = c.execute(
            "SELECT ip,mac,status,vendor,hostname,conflict FROM hosts"
            " WHERE snapshot_id=?", (sid,)).fetchall()
    return {**dict(snap), "hosts": [dict(h) for h in hosts]}


def diff(base_id: int, target_id: int) -> Dict:
    base = get_snapshot(base_id)
    target = get_snapshot(target_id)
    if base is None or target is None:
        return {"error": "快照不存在或已被清理"}
    bmap = {h["ip"]: h for h in base["hosts"]}
    tmap = {h["ip"]: h for h in target["hosts"]}
    added = [tmap[ip] for ip in tmap if ip not in bmap]
    removed = [bmap[ip] for ip in bmap if ip not in tmap]
    changed = []
    for ip in tmap:
        if ip in bmap:
            b, t = bmap[ip], tmap[ip]
            mac_changed = (b["mac"] or "") != (t["mac"] or "")
            status_changed = b["status"] != t["status"]
            if mac_changed or status_changed:
                changed.append({
                    "ip": ip,
                    "base_mac": b["mac"], "target_mac": t["mac"],
                    "base_status": b["status"], "target_status": t["status"],
                    "mac_changed": mac_changed, "status_changed": status_changed,
                    "vendor": t["vendor"] or b["vendor"],
                    "hostname": t["hostname"] or b["hostname"],
                })
    return {
        "base": {"id": base_id, "created_at": base["created_at"],
                 "targets": base["targets"]},
        "target": {"id": target_id, "created_at": target["created_at"],
                   "targets": target["targets"]},
        "added": added,
        "removed": removed,
        "changed": changed,
        "summary": {"added": len(added), "removed": len(removed),
                    "changed": len(changed)},
    }
