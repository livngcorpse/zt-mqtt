import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
os.environ["ZT_CONFIG_DIR"] = str(ROOT / "config")
sys.path.insert(0, str(ROOT / "src"))

from ztmqtt import probe


def test_scan_reports_all_ports_and_keeps_reachable_summary(monkeypatch):
    monkeypatch.setattr(probe, "NAME", "sensor_A")
    monkeypatch.setattr(probe, "tcp_try", lambda ip, port: "open" if port == 8883 else "blocked")

    result = probe.scan([80, 8883])

    assert result["from"] == "sensor_A"
    assert result["checked"] == 10
    assert len(result["results"]) == 10
    assert len(result["reachable"]) == 5
    assert all(row["ip"] for row in result["results"])
    assert {row["result"] for row in result["results"]} == {"open", "blocked"}
