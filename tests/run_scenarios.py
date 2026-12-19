#!/usr/bin/env python3
"""End-to-end demo scenarios + measurements. Run on the host AFTER `docker compose up -d`:
    python tests/run_scenarios.py            (writes results/report.md and results/*.json)
Needs only Python 3 + docker CLI on the host."""
import json, subprocess, time, uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEVICES = ["sensor_A", "camera_1", "actuator_A", "monitor"]
rows, raw = [], {}


def dx(container, *cmd, timeout=120):
    r = subprocess.run(["docker", "exec", container, *cmd], capture_output=True, text=True, timeout=timeout)
    return r.stdout.strip()


def pj(container, *cmd):
    out = dx(container, "python", "-m", *cmd)
    return json.loads(out.splitlines()[-1])


def cli(*a):
    return dx("dashboard", "python", "-m", "ztmqtt.cli", *a)


def q(sql, args=()):
    code = (
        "import json, os, sqlite3, sys\n"
        "request = json.load(sys.stdin)\n"
        "conn = sqlite3.connect(os.environ.get('ZT_DB', '/app/data/zt.db'), timeout=10)\n"
        "conn.row_factory = sqlite3.Row\n"
        "try:\n"
        " rows = conn.execute(request['sql'], request['args']).fetchall()\n"
        " print(json.dumps([dict(row) for row in rows]))\n"
        "finally:\n"
        " conn.close()\n"
    )
    result = subprocess.run(
        ["docker", "exec", "-i", "dashboard", "python", "-c", code],
        input=json.dumps({"sql": sql, "args": args}),
        capture_output=True,
        text=True,
        timeout=20,
    )
    if result.returncode:
        raise RuntimeError(f"SQLite query in dashboard failed: {result.stderr.strip()}")
    return json.loads(result.stdout)


def record(n, name, expected, ok, detail=""):
    rows.append((n, name, expected, "PASS" if ok else "FAIL", detail))
    print(f"[{'PASS' if ok else 'FAIL'}] {n}. {name}  {detail}")


def wait_for(fn, timeout=20, step=0.5):
    t = time.time()
    while time.time() - t < timeout:
        v = fn()
        if v:
            return v
        time.sleep(step)
    return None


def scan_count(dev):
    s = pj(dev, "ztmqtt.probe", "scan")
    return s["path_open"], {(r["device"], r["port"]) for r in s["reachable"]}


def main():
    cli("mode", "zero_trust"); cli("benchmark", "off")
    for d in DEVICES:
        cli("restore", d)
    time.sleep(2)

    # 1 normal operation
    t0 = time.time()
    ok = wait_for(lambda: q("SELECT 1 FROM telemetry WHERE ts>? AND topic LIKE '%sensor_A%'", (t0,)), 20)
    record(1, "Normal operation: sensor telemetry reaches monitor over TLS", "message delivered", bool(ok))

    # 2 wrong credentials
    r = pj("sensor_A", "ztmqtt.probe", "connect", "--password", "wrong-password")
    time.sleep(2)
    logged = q("SELECT 1 FROM events WHERE category='auth_failed' AND ts>?", (t0,))
    record(2, "Wrong credentials", "connection rejected + logged", (not r["connected"]) and bool(logged), r["reason"])

    # 3 unauthorized topic
    nonce = "FORCE_" + uuid.uuid4().hex[:8]
    t1 = time.time()
    pj("sensor_A", "ztmqtt.probe", "publish", "--topic", "lab/site1/actuator_A/command", "--payload", nonce)
    time.sleep(3)
    denied = q("SELECT 1 FROM events WHERE category='acl_denied' AND ts>=?", (t1,))
    leaked = q("SELECT 1 FROM events WHERE category='command_rx' AND message LIKE ?", (f"%{nonce}%",))
    record(3, "Sensor publishes to actuator command topic", "ACL denied + logged, actuator never sees it",
           bool(denied) and not leaked, f"denied_logged={bool(denied)} leaked={bool(leaked)}")

    # 4 lateral movement (zero trust)
    n, reach = scan_count("sensor_A")
    record(4, "Lateral movement from sensor_A", "only broker:8883 reachable", reach == {("broker", 8883)}, f"reachable={sorted(reach)}")

    # 5 compromised device
    t2 = time.time()
    cli("compromise", "camera_1")
    enf = wait_for(lambda: q("SELECT message FROM events WHERE category='enforced' AND device='camera_1' AND ts>=? ORDER BY id DESC", (t2,)), 15, 0.2)
    enf_ms = (time.time() - t2) * 1000
    n2, reach2 = scan_count("camera_1")
    login = pj("camera_1", "ztmqtt.probe", "connect")
    record(5, "Mark camera_1 compromised", "quarantined; reaches 0 peers", bool(enf) and n2 == 0 and not login["connected"],
           f"enforcement msg={enf[0]['message'] if enf else None}; peers reachable={n2}; mqtt_login={login['connected']}")
    raw["quarantine_enforcement_ms_observed"] = round(enf_ms)

    # 6 legitimate traffic after quarantine
    t3 = time.time()
    ok = wait_for(lambda: q("SELECT 1 FROM telemetry WHERE ts>? AND topic LIKE '%sensor_A%'", (t3,)), 20)
    n3, reach3 = scan_count("sensor_A")
    record(6, "Other devices keep working after quarantine", "sensor_A still delivers, still only broker:8883",
           bool(ok) and reach3 == {("broker", 8883)})
    time.sleep(3)
    blocked = q("SELECT message,COUNT(*) c FROM events WHERE category='blocked' AND device='camera_1' GROUP BY message")
    record(7, "Blocked attempts logged for quarantined device", "visible on dashboard", len(blocked) > 0, f"{len(blocked)} distinct blocked flows")
    cli("restore", "camera_1")

    # ---- measurements
    flat, zt = {}, {}
    cli("mode", "flat"); time.sleep(2)
    for d in DEVICES:
        flat[d] = scan_count(d)[0]
    cli("mode", "zero_trust"); time.sleep(2)
    for d in DEVICES:
        zt[d] = scan_count(d)[0]
    raw["lateral_flat"], raw["lateral_zero_trust"] = flat, zt

    times = []
    for i in range(5):
        ta = time.time(); cli("compromise", "actuator_A")
        wait_for(lambda: q("SELECT message FROM events WHERE category='enforced' AND device='actuator_A' AND ts>=?", (ta,)), 15, 0.1)
        times.append((time.time() - ta) * 1000); cli("restore", "actuator_A"); time.sleep(2)
    raw["quarantine_ms_5_runs"] = [round(x) for x in times]

    cli("benchmark", "on"); time.sleep(2)
    raw["bench_tls"] = pj("monitor", "ztmqtt.bench", "--n", "30")
    raw["bench_plain"] = pj("monitor", "ztmqtt.bench", "--n", "30", "--plain")

    # confidentiality: capture on the gateway, look for a secret marker
    marker = "SECRET_MARKER_" + uuid.uuid4().hex[:6]
    cap = ROOT / "data" / "captures" / "mqtt.pcap"
    cap.unlink(missing_ok=True)
    subprocess.run(["docker", "exec", "-d", "gateway", "tcpdump", "-i", "any", "-U", "-w", "/app/data/captures/mqtt.pcap", "tcp port 8883 or tcp port 1883"])
    time.sleep(2)
    pj("monitor", "ztmqtt.probe", "publish", "--topic", "lab/bench/x", "--payload", marker + "_TLS")
    pj("monitor", "ztmqtt.probe", "publish", "--plain", "--topic", "lab/bench/x", "--payload", marker + "_PLAIN")
    time.sleep(1); dx("gateway", "pkill", "tcpdump"); time.sleep(1)
    data = cap.read_bytes() if cap.exists() else b""
    raw["confidentiality"] = {"plain_payload_visible": (marker + "_PLAIN").encode() in data,
                              "tls_payload_visible": (marker + "_TLS").encode() in data, "pcap": str(cap)}
    cli("benchmark", "off")

    # ---- report
    L = ["# Test report", "", f"Generated {time.ctime()}", "", "## Demo scenarios", "",
         "| # | Scenario | Expected | Result | Detail |", "|---|---|---|---|---|"]
    L += [f"| {a} | {b} | {c} | {d} | {e} |" for a, b, c, d, e in rows]
    L += ["", "## Flat vs segmented (open network paths from each device to all others; 5 ports each)", "",
          "| Device | Flat | Zero Trust |", "|---|---|---|"] + [f"| {d} | {flat[d]} | {zt[d]} |" for d in DEVICES]
    b1, b2 = raw["bench_tls"], raw["bench_plain"]
    L += ["", "## Cost of TLS (monitor -> broker, n=30)", "", "| Mode | connect mean ms | connect p95 | latency mean ms | latency p95 | CPU s | RSS MB |", "|---|---|---|---|---|---|---|"]
    for b in (b2, b1):
        L.append(f"| {b['mode']} | {b['connect_ms_mean']} | {b['connect_ms_p95']} | {b['latency_ms_mean']} | {b['latency_ms_p95']} | {b['cpu_seconds']} | {b['max_rss_mb']} |")
    L += ["", f"## Quarantine enforcement time (status change -> rules applied, 5 runs, ms): {raw['quarantine_ms_5_runs']}",
          "", f"## Confidentiality: {raw['confidentiality']}", ""]
    out = ROOT / "results"; out.mkdir(exist_ok=True)
    (out / "report.md").write_text("\n".join(L)); (out / "raw.json").write_text(json.dumps(raw, indent=2))
    print("\nWrote results/report.md and results/raw.json")
    return 0 if all(r[3] == "PASS" for r in rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
