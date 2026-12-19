"""Logger service: the single writer of device-originated data.
  * UDP :5140  - JSON datagrams from devices (heartbeats, telemetry, connect results, command receipts)
  * tails the Mosquitto log - turns 'not authorised' / 'Denied PUBLISH' lines into security events
Identity of a UDP sender is taken from its SOURCE IP via the inventory (not from what it claims)."""
import json, os, re, socket, threading, time
from pathlib import Path

from .common import db, load_inventory, log_event, log_telemetry, seed_devices

MOSQ_LOG = Path(os.environ.get("MOSQ_LOG", "/mosquitto_log/mosquitto.log"))

PATTERNS = [  # (regex, category, severity, message template)
    (re.compile(r"New client connected from ([\d.]+):\d+ as (\S+) .*u'([^']*)'"), "mqtt_connect", "info",
     "client {1} connected from {0} (user {2})"),
    (re.compile(r"Client (\S+) disconnected, not authori[sz]ed"), "auth_failed", "warning",
     "login REJECTED for client {0}"),
    (re.compile(r"(?:Connection refused|bad user name|bad username).*"), "auth_failed", "warning", "login REJECTED"),
    (re.compile(r"Denied PUBLISH from (\S+) .*?'([^']+)'"), "acl_denied", "warning",
     "ACL DENIED publish by {0} to topic {1}"),
    (re.compile(r"Denied SUBSCRIBE from (\S+) .*?'([^']+)'"), "acl_denied", "warning",
     "ACL DENIED subscribe by {0} to topic {1}"),
    (re.compile(r"OpenSSL Error.*|TLS.*(?:error|failed).*", re.I), "tls_error", "warning", "TLS handshake problem"),
]


def tail_mosquitto():
    conn = db()
    pos, inode = 0, None
    while True:
        try:
            if not MOSQ_LOG.exists():
                time.sleep(1); continue
            st = MOSQ_LOG.stat()
            if inode != st.st_ino or st.st_size < pos:
                inode, pos = st.st_ino, 0
            with MOSQ_LOG.open("r", errors="replace") as f:
                f.seek(pos)
                for line in f:
                    line = line.strip()
                    for rx, cat, sev, tmpl in PATTERNS:
                        m = rx.search(line)
                        if m:
                            dev = next((n for n in sorted(DEVICES, key=len, reverse=True) if n in line), None)
                            msg = tmpl.format(*m.groups()) if m.groups() else tmpl
                            log_event(conn, "broker", cat, msg, device=dev, severity=sev)
                            break
                pos = f.tell()
        except Exception as e:
            print("tail error", e, flush=True)
        time.sleep(0.5)


def udp_server():
    conn = db()
    ip2dev = {d["ip"]: n for n, d in INV["devices"].items()}
    port = INV["logger"]["port"]
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", port))
    print(f"logger listening on udp/{port}", flush=True)
    while True:
        data, (src, _) = s.recvfrom(8192)
        try:
            m = json.loads(data.decode())
        except ValueError:
            continue
        dev = ip2dev.get(src, f"unknown@{src}")      # identity from source IP, never from the payload
        cat = m.get("category", "")
        try:
            if cat == "heartbeat":
                conn.execute("UPDATE devices SET last_seen=? WHERE name=?", (time.time(), dev)); conn.commit()
            elif cat == "telemetry":
                log_telemetry(conn, dev, m.get("topic", ""), m.get("payload", ""))
            else:
                log_event(conn, "device", cat, m.get("message", ""), device=dev, severity=m.get("severity", "info"))
        except Exception as e:
            print("udp handler error", e, flush=True)


INV = load_inventory()
DEVICES = set(INV["devices"])

if __name__ == "__main__":
    seed_devices(db(), INV)
    threading.Thread(target=tail_mosquitto, daemon=True).start()
    udp_server()
