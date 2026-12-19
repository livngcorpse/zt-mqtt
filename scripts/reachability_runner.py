#!/usr/bin/env python3
"""Host-side worker for dashboard_v2 network scans.

Run this from the repository root in a terminal with Docker available:
    python scripts/reachability_runner.py
It accepts only fixed probe commands for the known device containers.
"""
import json
import os
import re
import subprocess
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCAN_DIR = ROOT / "data" / "dashboard_v2"
REQUEST_FILE = SCAN_DIR / "scan-request.json"
RESULT_FILE = SCAN_DIR / "scan-result.json"
STATUS_FILE = SCAN_DIR / "runner-status.json"
SOURCES = ("sensor_A", "camera_1", "actuator_A", "monitor")
CONTAINERS = ("broker", "monitor", "sensor_A", "camera_1", "actuator_A", "logger", "gateway", "dashboard")
PORTS = "22,80,554,1883,8883"
SCAN_ID_RE = re.compile(r"[0-9a-f]{32}\Z")


def write_json_atomic(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + "." + uuid.uuid4().hex + ".tmp")
    temp.write_text(json.dumps(value), encoding="utf-8")
    try:
        for attempt in range(5):
            try:
                os.replace(temp, path)
                return
            except PermissionError:
                if attempt == 4:
                    raise
                time.sleep(0.05 * (attempt + 1))
    finally:
        try:
            temp.unlink()
        except FileNotFoundError:
            pass


def inspect_containers():
    states, errors = {}, []
    for name in CONTAINERS:
        try:
            result = subprocess.run(
                ["docker", "inspect", "--format={{.State.Status}}", name],
                capture_output=True,
                text=True,
                timeout=5,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            errors.append(f"{name}: {exc}")
            continue
        if result.returncode:
            errors.append(f"{name}: {(result.stderr or result.stdout).strip()}")
        else:
            states[name] = result.stdout.strip()
    return states, errors


def firewall_matches(mode, benchmark_plain):
    try:
        result = subprocess.run(
            ["docker", "exec", "gateway", "nft", "list", "chain", "inet", "ztfw", "forward"],
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    expected = "policy accept;" if mode == "flat" else "policy drop;"
    if result.returncode != 0 or expected not in result.stdout:
        return False
    if mode == "zero_trust":
        has_benchmark_rule = "allow_monitor__broker_tcp_1883_benchmark" in result.stdout
        return has_benchmark_rule == benchmark_plain
    return True


def wait_for_firewall(mode, benchmark_plain, timeout=20):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if firewall_matches(mode, benchmark_plain):
            return
        time.sleep(0.5)
    raise RuntimeError(f"gateway firewall did not apply {mode!r} policy within {timeout}s")


def run_probe(source):
    try:
        result = subprocess.run(
            ["docker", "exec", source, "python", "-m", "ztmqtt.probe", "scan", "--ports", PORTS],
            capture_output=True,
            text=True,
            timeout=120,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeError(f"{source}: probe command failed: {exc}") from exc
    if result.returncode:
        raise RuntimeError(f"{source}: probe exited {result.returncode}: {(result.stderr or result.stdout).strip()}")
    try:
        output = json.loads(result.stdout.splitlines()[-1])
    except (IndexError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"{source}: probe returned invalid JSON") from exc
    if output.get("from") != source or not isinstance(output.get("results"), list):
        raise RuntimeError(f"{source}: probe output is missing expected scan results")
    return output


def process_request(work_file):
    request = json.loads(work_file.read_text(encoding="utf-8"))
    scan_id = request.get("scan_id")
    mode = request.get("mode")
    benchmark_plain = request.get("benchmark_plain", False)
    if not isinstance(scan_id, str) or not SCAN_ID_RE.fullmatch(scan_id):
        raise ValueError("invalid scan_id in request")
    if mode not in ("flat", "zero_trust"):
        raise ValueError("invalid policy mode in request")
    if not isinstance(benchmark_plain, bool):
        raise ValueError("invalid benchmark_plain setting in request")

    started = time.time()
    wait_for_firewall(mode, benchmark_plain)
    outcomes, errors = [], []
    for source in SOURCES:
        try:
            scan = run_probe(source)
            for check in scan["results"]:
                outcomes.append({
                    "source": source,
                    "destination": check["device"],
                    "ip": check["ip"],
                    "protocol": "TCP",
                    "port": check["port"],
                    "result": check["result"],
                })
        except RuntimeError as exc:
            errors.append(str(exc))

    completed = time.time()
    status = "complete" if not errors else ("partial" if outcomes else "failed")
    write_json_atomic(RESULT_FILE, {
        "scan_id": scan_id,
        "mode": mode,
        "benchmark_plain": benchmark_plain,
        "status": status,
        "started_at": started,
        "completed_at": completed,
        "checked": len(outcomes),
        "results": outcomes,
        "errors": errors,
    })
    print(f"[{status}] {mode} scan {scan_id}: {len(outcomes)} checks", flush=True)


def main():
    print("Reachability runner started; waiting for dashboard scan requests.", flush=True)
    SCAN_DIR.mkdir(parents=True, exist_ok=True)
    last_status = 0.0
    while True:
        now = time.time()
        if now - last_status >= 3:
            states, errors = inspect_containers()
            write_json_atomic(STATUS_FILE, {
                "last_seen": now,
                "containers": states,
                "docker_errors": errors,
            })
            last_status = now

        if REQUEST_FILE.exists():
            scan_id = uuid.uuid4().hex
            work_file = SCAN_DIR / f"scan-working-{scan_id}.json"
            try:
                os.replace(REQUEST_FILE, work_file)
            except FileNotFoundError:
                time.sleep(0.25)
                continue
            try:
                process_request(work_file)
            except (OSError, ValueError, json.JSONDecodeError, RuntimeError) as exc:
                request = {}
                try:
                    request = json.loads(work_file.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    pass
                requested_id = request.get("scan_id")
                if isinstance(requested_id, str) and SCAN_ID_RE.fullmatch(requested_id):
                    write_json_atomic(RESULT_FILE, {
                        "scan_id": requested_id,
                        "mode": request.get("mode"),
                        "benchmark_plain": request.get("benchmark_plain", False),
                        "status": "failed",
                        "started_at": time.time(),
                        "completed_at": time.time(),
                        "checked": 0,
                        "results": [],
                        "errors": [str(exc)],
                    })
                print(f"[failed] scan request: {exc}", flush=True)
            finally:
                work_file.unlink(missing_ok=True)
        time.sleep(0.25)


if __name__ == "__main__":
    main()
