import os
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
os.environ["ZT_CONFIG_DIR"] = str(ROOT / "config")
sys.path.insert(0, str(ROOT / "src"))

from ztmqtt import common


def test_policy_mode_migration_and_new_records(tmp_path, monkeypatch):
    database = tmp_path / "zt.db"
    conn = sqlite3.connect(database)
    conn.executescript(
        """
        CREATE TABLE events(
          id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, source TEXT, device TEXT,
          category TEXT, severity TEXT, message TEXT);
        CREATE TABLE telemetry(
          id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, device TEXT, topic TEXT, payload TEXT);
        CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT);
        INSERT INTO settings VALUES('policy_mode', 'flat');
        INSERT INTO events(ts,source,category,message) VALUES(1,'old','test','older event');
        INSERT INTO telemetry(ts,device,topic,payload) VALUES(1,'sensor_A','test','{}');
        """
    )
    conn.close()
    monkeypatch.setattr(common, "DB_PATH", str(database))

    conn = common.db()
    try:
        old_event = conn.execute("SELECT policy_mode FROM events").fetchone()
        old_telemetry = conn.execute("SELECT policy_mode FROM telemetry").fetchone()
        assert old_event["policy_mode"] is None
        assert old_telemetry["policy_mode"] is None

        common.log_event(conn, "test", "event", "flat event")
        common.log_telemetry(conn, "sensor_A", "test", '{"temp": 25}')
        assert conn.execute(
            "SELECT policy_mode FROM events ORDER BY id DESC LIMIT 1"
        ).fetchone()["policy_mode"] == "flat"
        assert conn.execute(
            "SELECT policy_mode FROM telemetry ORDER BY id DESC LIMIT 1"
        ).fetchone()["policy_mode"] == "flat"

        common.set_setting(conn, "policy_mode", "zero_trust")
        common.log_event(conn, "test", "event", "zero-trust event")
        common.log_telemetry(conn, "sensor_A", "test", '{"temp": 26}')
        assert conn.execute(
            "SELECT policy_mode FROM events ORDER BY id DESC LIMIT 1"
        ).fetchone()["policy_mode"] == "zero_trust"
        assert conn.execute(
            "SELECT policy_mode FROM telemetry ORDER BY id DESC LIMIT 1"
        ).fetchone()["policy_mode"] == "zero_trust"
    finally:
        conn.close()
