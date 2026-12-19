import json
import os
import sqlite3
import subprocess
import threading
import time
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

DATA_DIR = os.path.expanduser("~/.rcodex/traffic-monitor")
DB_PATH = os.path.join(DATA_DIR, "traffic.sqlite")
MIHOMO_URL = "http://127.0.0.1:9090/connections"
LISTEN_HOST = "127.0.0.1"
LISTEN_PORT = 9199
POLL_INTERVAL = 5

os.makedirs(DATA_DIR, exist_ok=True)
DB_LOCK = threading.Lock()


def init_db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS minute_stats (
            minute_ts INTEGER PRIMARY KEY,
            proxy_up INTEGER NOT NULL DEFAULT 0,
            proxy_down INTEGER NOT NULL DEFAULT 0,
            direct_up INTEGER NOT NULL DEFAULT 0,
            direct_down INTEGER NOT NULL DEFAULT 0,
            en0_in INTEGER NOT NULL DEFAULT 0,
            en0_out INTEGER NOT NULL DEFAULT 0
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS entity_stats (
            hour_ts INTEGER NOT NULL,
            route TEXT NOT NULL,
            process TEXT NOT NULL,
            host TEXT NOT NULL,
            up_bytes INTEGER NOT NULL DEFAULT 0,
            down_bytes INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (hour_ts, route, process, host)
        )
    """)
    conn.commit()
    return conn


DB = init_db()
STATE = {
    "mihomo_connected": False,
    "last_poll": 0,
    "active_connections": 0,
    "last_error": "",
}


def read_en0_bytes():
    try:
        out = subprocess.check_output(["netstat", "-ib"], text=True, timeout=3)
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 10 and parts[0] == "en0" and parts[2].startswith("<Link#"):
                # Name Mtu Network Address Ipkts Ierrs Ibytes Opkts Oerrs Obytes Coll
                return int(parts[6]), int(parts[9])
    except Exception:
        pass
    return None


def is_direct_chain(chains) -> bool:
    if not chains:
        return True
    upper = [str(c).upper() for c in chains]
    return all(c in ("DIRECT", "REJECT", "REJECT-DROP", "PASS") for c in upper)


FLCLASH_CONFIG = os.path.expanduser("~/Library/Application Support/com.follow.clash/config.yaml")


FLCLASH_PLIST = os.path.expanduser("~/Library/Preferences/com.follow.clash.plist")


def read_mihomo_secret() -> str:
    try:
        import plistlib
        with open(FLCLASH_PLIST, "rb") as f:
            pl = plistlib.load(f)
        raw = pl.get("flutter.config")
        if raw:
            cfg = json.loads(raw)
            sec = (cfg.get("patchClashConfig") or {}).get("secret")
            if sec:
                return str(sec)
    except Exception:
        pass
    try:
        with open(FLCLASH_CONFIG, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                s = line.strip()
                if s.startswith("secret:"):
                    val = s.split(":", 1)[1].strip().strip('"').strip("'")
                    if val:
                        return val
    except Exception:
        pass
    return ""


def collector_loop():
    prev_conns = {}
    prev_en0 = read_en0_bytes()

    while True:
        loop_t0 = time.monotonic()
        now_ts = int(time.time())
        minute_ts = (now_ts // 60) * 60
        hour_ts = (now_ts // 3600) * 3600

        proxy_up = proxy_down = direct_up = direct_down = 0
        entity_deltas = {}

        # 1. Poll Mihomo /connections
        try:
            headers = {}
            secret = read_mihomo_secret()
            if secret:
                headers["Authorization"] = f"Bearer {secret}"
            req = urllib.request.Request(MIHOMO_URL, headers=headers)
            with urllib.request.urlopen(req, timeout=2) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
            conns = data.get("connections") or []
            STATE["mihomo_connected"] = True
            STATE["active_connections"] = len(conns)
            STATE["last_error"] = ""

            curr_conns = {}
            for c in conns:
                cid = c.get("id")
                if not cid:
                    continue
                up = int(c.get("upload") or 0)
                down = int(c.get("download") or 0)
                curr_conns[cid] = (up, down)
                prev_up, prev_down = prev_conns.get(cid, (0, 0))
                du = max(0, up - prev_up)
                dd = max(0, down - prev_down)
                if du == 0 and dd == 0:
                    continue
                direct = is_direct_chain(c.get("chains"))
                route = "direct" if direct else "proxy"
                if direct:
                    direct_up += du
                    direct_down += dd
                else:
                    proxy_up += du
                    proxy_down += dd
                meta = c.get("metadata") or {}
                proc = str(meta.get("process") or "unknown")[:80]
                host = str(meta.get("host") or meta.get("destinationIP") or "unknown")[:120]
                ekey = (route, proc, host)
                old = entity_deltas.get(ekey, (0, 0))
                entity_deltas[ekey] = (old[0] + du, old[1] + dd)
            prev_conns = curr_conns
        except Exception as e:
            STATE["mihomo_connected"] = False
            STATE["last_error"] = str(e)[:120]

        # 2. Poll en0 hardware interface
        en0_in = en0_out = 0
        curr_en0 = read_en0_bytes()
        if curr_en0 and prev_en0:
            en0_in = max(0, curr_en0[0] - prev_en0[0])
            en0_out = max(0, curr_en0[1] - prev_en0[1])
        if curr_en0:
            prev_en0 = curr_en0

        STATE["last_poll"] = now_ts

        if any((proxy_up, proxy_down, direct_up, direct_down, en0_in, en0_out)):
            with DB_LOCK:
                DB.execute(
                    """
                    INSERT INTO minute_stats (minute_ts, proxy_up, proxy_down, direct_up, direct_down, en0_in, en0_out)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(minute_ts) DO UPDATE SET
                        proxy_up = proxy_up + excluded.proxy_up,
                        proxy_down = proxy_down + excluded.proxy_down,
                        direct_up = direct_up + excluded.direct_up,
                        direct_down = direct_down + excluded.direct_down,
                        en0_in = en0_in + excluded.en0_in,
                        en0_out = en0_out + excluded.en0_out
                    """,
                    (minute_ts, proxy_up, proxy_down, direct_up, direct_down, en0_in, en0_out),
                )
                for (route, proc, host), (du, dd) in entity_deltas.items():
                    DB.execute(
                        """
                        INSERT INTO entity_stats (hour_ts, route, process, host, up_bytes, down_bytes)
                        VALUES (?, ?, ?, ?, ?, ?)
                        ON CONFLICT(hour_ts, route, process, host) DO UPDATE SET
                            up_bytes = up_bytes + excluded.up_bytes,
                            down_bytes = down_bytes + excluded.down_bytes
                        """,
                        (hour_ts, route, proc, host, du, dd),
                    )
                DB.commit()

        try:
            write_snapshot()
        except Exception as exc:
            STATE["last_error"] = f"snapshot:{exc}"

        elapsed = time.monotonic() - loop_t0
        time.sleep(max(1.0, POLL_INTERVAL - elapsed))


SNAPSHOT_PATH = os.path.expanduser("~/.rcodex/gateway/user-plugins/data/abner.traffic-monitor/kv.json")


def write_snapshot():
    os.makedirs(os.path.dirname(SNAPSHOT_PATH), exist_ok=True)
    payload = {
        "ok": True,
        "generatedAt": int(time.time()),
        "status": dict(STATE),
        "ranges": {
            rk: query_stats(rk) for rk in ("1h", "today", "yesterday", "24h", "7d", "all")
        },
    }
    tmp = SNAPSHOT_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"snapshot": payload}, f, ensure_ascii=False)
    os.replace(tmp, SNAPSHOT_PATH)


def query_stats(range_key: str, since_param: str = ""):
    now_ts = int(time.time())
    until_ts = now_ts + 3600
    if since_param:
        try:
            dt = datetime.fromisoformat(since_param.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone(timedelta(hours=8)))
            since_ts = int(dt.timestamp())
        except Exception:
            since_ts = now_ts - 86400
    elif range_key == "today":
        tz_cn = timezone(timedelta(hours=8))
        now_cn = datetime.fromtimestamp(now_ts, tz_cn)
        since_ts = int(now_cn.replace(hour=0, minute=0, second=0, microsecond=0).timestamp())
    elif range_key == "yesterday":
        tz_cn = timezone(timedelta(hours=8))
        now_cn = datetime.fromtimestamp(now_ts, tz_cn)
        today_start = int(now_cn.replace(hour=0, minute=0, second=0, microsecond=0).timestamp())
        since_ts = today_start - 86400
        until_ts = today_start
    else:
        deltas = {"1h": 3600, "24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400, "all": 0}
        delta = deltas.get(range_key, 86400)
        since_ts = 0 if delta == 0 else now_ts - delta

    since_hour = (since_ts // 3600) * 3600
    until_hour = until_ts

    with DB_LOCK:
        row = DB.execute(
            """
            SELECT
                COALESCE(SUM(proxy_up), 0),
                COALESCE(SUM(proxy_down), 0),
                COALESCE(SUM(direct_up), 0),
                COALESCE(SUM(direct_down), 0),
                COALESCE(SUM(en0_in), 0),
                COALESCE(SUM(en0_out), 0)
            FROM minute_stats
            WHERE minute_ts >= ? AND minute_ts < ?
            """,
            (since_ts, until_ts),
        ).fetchone()

        hourly_rows = DB.execute(
            """
            SELECT
                (minute_ts / 3600) * 3600 AS h,
                SUM(proxy_up + proxy_down) AS proxy_total,
                SUM(direct_up + direct_down) AS direct_total,
                SUM(en0_in + en0_out) AS en0_total
            FROM minute_stats
            WHERE minute_ts >= ? AND minute_ts < ?
            GROUP BY h
            ORDER BY h ASC
            LIMIT 168
            """,
            (since_ts, until_ts),
        ).fetchall()

        top_procs = DB.execute(
            """
            SELECT process, SUM(up_bytes) AS up_b, SUM(down_bytes) AS down_b, SUM(up_bytes + down_bytes) AS tot
            FROM entity_stats
            WHERE hour_ts >= ? AND hour_ts < ? AND route = 'proxy'
            GROUP BY process
            ORDER BY tot DESC
            LIMIT 12
            """,
            (since_hour, until_hour),
        ).fetchall()

        top_hosts = DB.execute(
            """
            SELECT host, process, SUM(up_bytes + down_bytes) AS tot
            FROM entity_stats
            WHERE hour_ts >= ? AND hour_ts < ? AND route = 'proxy'
            GROUP BY host, process
            ORDER BY tot DESC
            LIMIT 15
            """,
            (since_hour, until_hour),
        ).fetchall()

    p_up, p_down, d_up, d_down, e_in, e_out = row
    proxy_total = p_up + p_down
    en0_total = e_in + e_out
    non_proxy_total = max(d_up + d_down, en0_total - proxy_total)
    grand_total = proxy_total + non_proxy_total
    proxy_ratio = round((proxy_total / grand_total * 100.0), 1) if grand_total > 0 else 0.0

    tz = timezone(timedelta(hours=8))
    series = []
    for h, pt, dt_b, et in hourly_rows:
        non_p = max(dt_b, et - pt)
        series.append({
            "hour": datetime.fromtimestamp(h, tz).strftime("%m-%d %H:00"),
            "proxyBytes": pt,
            "directBytes": non_p,
        })

    return {
        "ok": True,
        "status": dict(STATE),
        "range": range_key,
        "sinceTs": since_ts,
        "summary": {
            "proxyUpBytes": p_up,
            "proxyDownBytes": p_down,
            "proxyTotalBytes": proxy_total,
            "directRuleBytes": d_up + d_down,
            "en0TotalBytes": en0_total,
            "nonProxyTotalBytes": non_proxy_total,
            "grandTotalBytes": grand_total,
            "proxyRatioPct": proxy_ratio,
        },
        "series": series,
        "topProcesses": [{"process": r[0], "upBytes": r[1], "downBytes": r[2], "totalBytes": r[3]} for r in top_procs],
        "topHosts": [{"host": r[0], "process": r[1], "totalBytes": r[2]} for r in top_hosts],
    }


class Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/health":
            self._send_json(200, {"ok": True, "status": STATE})
            return
        if parsed.path == "/api/stats":
            qs = parse_qs(parsed.query)
            rk = (qs.get("range") or ["24h"])[0]
            since_p = (qs.get("since") or [""])[0]
            self._send_json(200, query_stats(rk, since_p))
            return
        self._send_json(404, {"error": "not_found"})

    def _send_json(self, code: int, payload: dict):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    t = threading.Thread(target=collector_loop, daemon=True)
    t.start()
    server = ThreadingHTTPServer((LISTEN_HOST, LISTEN_PORT), Handler)
    server.serve_forever()
