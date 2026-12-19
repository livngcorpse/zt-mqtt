"""Shared helpers: config loading, SQLite access, event reporting, MQTT client factory."""
import json, os, socket, sqlite3, threading, time
from pathlib import Path

import yaml

CONFIG_DIR = Path(os.environ.get("ZT_CONFIG_DIR", "/app/config"))
DB_PATH = os.environ.get("ZT_DB", "/app/data/zt.db")
CA_FILE = os.environ.get("CA_FILE", "/app/certs/ca.crt")


def load_inventory():
    return yaml.safe_load((CONFIG_DIR / "inventory.yaml").read_text())


def load_policies():
    return yaml.safe_load((CONFIG_DIR / "policies.yaml").read_text())


# ----------------------------------------------------------------------------- SQLite
SCHEMA = """
CREATE TABLE IF NOT EXISTS devices(
  name TEXT PRIMARY KEY, role TEXT, ip TEXT,
  status TEXT NOT NULL DEFAULT 'normal',      -- normal | compromised
  status_changed_at REAL, last_seen REAL);
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, source TEXT, device TEXT,
  category TEXT, severity TEXT, message TEXT, policy_mode TEXT);
CREATE TABLE IF NOT EXISTS telemetry(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, device TEXT, topic TEXT, payload TEXT,
  policy_mode TEXT);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT);
CREATE INDEX IF NOT EXISTS ev_ts ON events(ts);
CREATE INDEX IF NOT EXISTS tel_ts ON telemetry(ts);
"""
DEFAULT_SETTINGS = {"policy_mode": "zero_trust", "benchmark_plain": "0"}


def db():
    Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    for table in ("events", "telemetry"):
        columns = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}
        if "policy_mode" not in columns:
            try:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN policy_mode TEXT")
            except sqlite3.OperationalError:
                columns = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}
                if "policy_mode" not in columns:
                    raise
    for k, v in DEFAULT_SETTINGS.items():
        conn.execute("INSERT OR IGNORE INTO settings VALUES(?,?)", (k, v))
    conn.commit()
    return conn


def seed_devices(conn, inv):
    for name, d in inv["devices"].items():
        conn.execute("INSERT OR IGNORE INTO devices(name,role,ip,status,status_changed_at) VALUES(?,?,?,?,?)",
                     (name, d["role"], d["ip"], "normal", time.time()))
    conn.commit()


def get_setting(conn, key):
    r = conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return r["value"] if r else DEFAULT_SETTINGS.get(key)


def set_setting(conn, key, value):
    conn.execute("INSERT INTO settings VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, str(value)))
    conn.commit()


def log_event(conn, source, category, message, device=None, severity="info", ts=None):
    conn.execute(
        "INSERT INTO events(ts,source,device,category,severity,message,policy_mode) "
        "VALUES(?,?,?,?,?,?,COALESCE((SELECT value FROM settings WHERE key='policy_mode'),?))",
        (time.time() if ts is None else ts, source, device, category, severity, message,
         DEFAULT_SETTINGS["policy_mode"]),
    )
    conn.commit()


def log_telemetry(conn, device, topic, payload, ts=None):
    conn.execute(
        "INSERT INTO telemetry(ts,device,topic,payload,policy_mode) "
        "VALUES(?,?,?,?,COALESCE((SELECT value FROM settings WHERE key='policy_mode'),?))",
        (time.time() if ts is None else ts, device, topic, payload, DEFAULT_SETTINGS["policy_mode"]),
    )
    conn.commit()


def set_status(conn, device, status):
    """Mark a device normal/compromised. The policy engine notices the change and re-writes the firewall."""
    now = time.time()
    conn.execute("UPDATE devices SET status=?, status_changed_at=? WHERE name=?", (status, now, device))
    conn.commit()
    log_event(conn, "dashboard", "status_change", f"{device} marked {status.upper()}", device=device,
              severity="warning" if status == "compromised" else "info", ts=now)
    return now


# ----------------------------------------------------------------------------- device -> logger reporting
class Reporter:
    """Devices never touch the database. They send small JSON datagrams to the logger (the 'logging path'),
    which is the one destination even a quarantined device may still reach."""

    def __init__(self, device):
        inv = load_inventory()
        self.device = device
        self.addr = (inv["logger"]["host"], inv["logger"]["port"])
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    def send(self, category, message="", severity="info", **extra):
        try:
            self.sock.sendto(json.dumps({"device": self.device, "category": category, "message": message,
                                         "severity": severity, "ts": time.time(), **extra}).encode(), self.addr)
        except OSError:
            pass

    def start_heartbeat(self, every=3.0):
        def loop():
            while True:
                self.send("heartbeat")
                time.sleep(every)
        threading.Thread(target=loop, daemon=True).start()


# ----------------------------------------------------------------------------- MQTT client factory
def mqtt_client(client_id, user, password, tls=True):
    import paho.mqtt.client as mqtt
    c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=client_id)
    c.username_pw_set(user, password)
    if tls:
        c.tls_set(ca_certs=CA_FILE)          # verifies the broker certificate against our private CA
    c.reconnect_delay_set(1, 8)
    return c


def mqtt_target(tls=True):
    m = load_inventory()["mqtt"]
    return m["host"], (m["tls_port"] if tls else m["plain_port"])
