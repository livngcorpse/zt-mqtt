"""A clearer, optional operations dashboard for the zero-trust MQTT lab."""
import ipaddress
import json
import os
import time
import uuid
from pathlib import Path

import pandas as pd
import streamlit as st

from ztmqtt.common import db, get_setting, load_inventory, log_event, seed_devices, set_setting, set_status

st.set_page_config(page_title="Zero-Trust MQTT Monitor", layout="wide")
st.title("Zero-Trust MQTT Monitor")
st.caption("Live device state, policy comparison, and security evidence")

conn = db()
inventory = load_inventory()
seed_devices(conn, inventory)
SCAN_DIR = Path(os.environ.get("ZT_SCAN_DIR", "/app/data/dashboard_v2"))
SCAN_REQUEST = SCAN_DIR / "scan-request.json"
SCAN_RESULT = SCAN_DIR / "scan-result.json"
RUNNER_STATUS = SCAN_DIR / "runner-status.json"
ACTIVE_ROLES = {"sensor", "camera", "actuator", "monitor"}
SCAN_SOURCES = ["sensor_A", "camera_1", "actuator_A", "monitor"]


def query(sql, args=()):
    return pd.read_sql_query(sql, conn, params=args)


def read_json(path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError):
        return None


def request_scan(mode, benchmark_plain):
    scan_id = uuid.uuid4().hex
    SCAN_DIR.mkdir(parents=True, exist_ok=True)
    request_path = SCAN_DIR / ("scan-request-" + scan_id + ".tmp")
    request_path.write_text(json.dumps({
        "scan_id": scan_id,
        "mode": mode,
        "benchmark_plain": benchmark_plain,
        "requested_at": time.time(),
    }), encoding="utf-8")
    os.replace(request_path, SCAN_REQUEST)
    st.session_state["scan_id"] = scan_id
    st.session_state["scan_requested_at"] = time.time()
    return scan_id


def runner_is_online(status):
    return bool(status and time.time() - status.get("last_seen", 0) < 12)


def display_time(value):
    if not value:
        return "—"
    return pd.to_datetime(value, unit="s").strftime("%Y-%m-%d %H:%M:%S")


def policy_label(mode):
    return {"zero_trust": "Zero Trust", "flat": "Flat"}.get(mode, "Unknown")


@st.fragment(run_every=2)
def render_dashboard():
    mode = get_setting(conn, "policy_mode") or "zero_trust"
    benchmark_plain = get_setting(conn, "benchmark_plain") == "1"
    if "observed_policy_mode" not in st.session_state:
        st.session_state["policy_mode_select"] = mode
        st.session_state["observed_policy_mode"] = mode
    elif st.session_state["observed_policy_mode"] != mode:
        st.session_state["policy_mode_select"] = mode
        st.session_state["observed_policy_mode"] = mode
    if "observed_benchmark_plain" not in st.session_state:
        st.session_state["benchmark_plain_select"] = benchmark_plain
        st.session_state["observed_benchmark_plain"] = benchmark_plain
    elif st.session_state["observed_benchmark_plain"] != benchmark_plain:
        st.session_state["benchmark_plain_select"] = benchmark_plain
        st.session_state["observed_benchmark_plain"] = benchmark_plain

    left, second, middle, right = st.columns([2, 2, 1, 2])
    selected_mode = left.radio(
        "Network policy",
        ["zero_trust", "flat"],
        format_func=lambda value: "Zero Trust" if value == "zero_trust" else "Flat",
        horizontal=True,
        key="policy_mode_select",
        help="Changing this applies the policy and starts a fresh full reachability scan.",
    )
    selected_benchmark = second.toggle(
        "Benchmark: allow plain MQTT",
        key="benchmark_plain_select",
        help="When enabled, monitor may reach broker port 1883 for TLS comparison tests.",
    )
    runner_status = read_json(RUNNER_STATUS)
    if runner_is_online(runner_status):
        middle.success("Scan runner online")
    else:
        middle.warning("Scan runner offline")
    middle.caption("Policy currently shown: " + ("Zero Trust" if mode == "zero_trust" else "Flat"))

    if selected_mode != mode or selected_benchmark != benchmark_plain:
        if selected_mode != mode:
            set_setting(conn, "policy_mode", selected_mode)
            log_event(conn, "dashboard_v2", "setting", f"policy_mode={selected_mode}")
            st.session_state["observed_policy_mode"] = selected_mode
        if selected_benchmark != benchmark_plain:
            value = "1" if selected_benchmark else "0"
            set_setting(conn, "benchmark_plain", value)
            log_event(conn, "dashboard_v2", "setting", f"benchmark_plain={value}")
            st.session_state["observed_benchmark_plain"] = selected_benchmark
        request_scan(selected_mode, selected_benchmark)
        st.session_state["policy_notice"] = "Settings updated; waiting for gateway enforcement and a fresh scan."
        mode = selected_mode
        benchmark_plain = selected_benchmark

    if "scan_id" not in st.session_state:
        request_scan(mode, benchmark_plain)
    if "policy_notice" in st.session_state:
        right.info(st.session_state.pop("policy_notice"))
    else:
        right.caption(
            f"Current policy: {'Zero Trust' if mode == 'zero_trust' else 'Flat'} · "
            f"plain MQTT exception: {'On' if benchmark_plain else 'Off'}. "
            "Changing settings clears the prior scan; event history is retained."
        )

    current_scan_id = st.session_state.get("scan_id")
    current_scan = read_json(SCAN_RESULT)
    if not current_scan or current_scan.get("scan_id") != current_scan_id:
        st.info("Fresh reachability scan queued for the current settings; previous scan results are cleared.")
    elif current_scan.get("status") in ("complete", "partial"):
        checks = current_scan.get("results", [])
        reachable_count = sum(item.get("result") in ("open", "refused") for item in checks)
        blocked_count = sum(item.get("result") == "blocked" for item in checks)
        summary = (
            f"Fresh scan: {current_scan.get('checked', 0)} port checks · "
            f"{reachable_count} reachable · {blocked_count} blocked."
        )
        if current_scan.get("status") == "complete":
            st.success(summary)
        else:
            st.warning(summary)
    else:
        st.error("The fresh reachability scan failed; see its details in the Reachability tab.")

    devices_tab, quarantine_tab, reachability_tab = st.tabs(
        ["Devices", "Quarantine", "Reachability"]
    )

    device_rows = query(
        "SELECT name, role, ip, status, last_seen FROM devices ORDER BY name"
    )
    heartbeat_now = time.time()
    runner_containers = (runner_status or {}).get("containers", {})

    with devices_tab:
        st.subheader("Inventory and current health")
        rendered = []
        for row in device_rows.itertuples(index=False):
            subnet = str(ipaddress.ip_network(f"{row.ip}/24", strict=False))
            if row.role in ACTIVE_ROLES:
                online = bool(row.last_seen and heartbeat_now - row.last_seen < 10)
                health = "Online" if online else "No recent heartbeat"
                last_seen = display_time(row.last_seen)
            else:
                container_state = runner_containers.get(row.name)
                health = container_state.title() if container_state else "Unknown"
                last_seen = "Not heartbeat-monitored"
            rendered.append({
                "Device": row.name,
                "Role": row.role,
                "IP": row.ip,
                "Subnet": subnet,
                "Health": health,
                "Security state": row.status if row.role in ACTIVE_ROLES else "—",
                "Last heartbeat": last_seen,
            })
        rendered.append({
            "Device": "gateway",
            "Role": "router / policy engine",
            "IP": "10.10.1.254–10.10.6.254",
            "Subnet": "All six /24 segments",
            "Health": runner_containers.get("gateway", "Unknown").title(),
            "Security state": "—",
            "Last heartbeat": "Not heartbeat-monitored",
        })
        st.dataframe(pd.DataFrame(rendered), use_container_width=True, hide_index=True)
        if not runner_is_online(runner_status):
            st.caption("Broker, logger, and gateway health require the host scan runner; device online status uses heartbeats.")

    with quarantine_tab:
        st.subheader("Compromise controls")
        if mode == "flat":
            st.warning("Flat mode accepts forwarded traffic, so marking a device compromised will not enforce network quarantine until Zero Trust mode is active.")
        for row in device_rows.itertuples(index=False):
            if row.role not in ACTIVE_ROLES:
                continue
            name_col, ip_col, status_col, action_col = st.columns([2, 2, 2, 2])
            name_col.write(f"**{row.name}**")
            ip_col.code(row.ip)
            status_col.write("QUARANTINED" if row.status == "compromised" else "Normal")
            if row.status == "compromised":
                if action_col.button("Restore", key=f"restore_{row.name}", use_container_width=True):
                    set_status(conn, row.name, "normal")
                    st.rerun()
            elif action_col.button("Mark compromised", key=f"compromise_{row.name}", use_container_width=True):
                set_status(conn, row.name, "compromised")
                st.rerun()

    with reachability_tab:
        st.subheader("Device-to-device TCP reachability")
        st.caption("A refused connection means the network path is reachable but no service is listening. Blocked means the path did not get through.")
        st.caption("The active sweep checks TCP ports 22, 80, 554, 1883, and 8883. UDP/5140 to the logger is an intentional logging exception and is not probed here.")
        if st.button("Scan again", key="scan_again"):
            request_scan(mode, benchmark_plain)
            st.rerun()

        current_scan_id = st.session_state.get("scan_id")
        scan_result = read_json(SCAN_RESULT)
        if not runner_is_online(runner_status):
            st.info("Start the host runner in a terminal: `python scripts/reachability_runner.py`")
        if not scan_result or scan_result.get("scan_id") != current_scan_id:
            st.info("Waiting for the scan runner to complete a fresh scan for the current policy.")
        elif scan_result.get("status") not in ("complete", "partial"):
            st.error(f"Scan status: {scan_result.get('status', 'unknown')}")
            for error in scan_result.get("errors", []):
                st.write(error)
        else:
            st.caption(
                f"Policy: {'Zero Trust' if scan_result['mode'] == 'zero_trust' else 'Flat'} · "
                f"plain MQTT exception: {'On' if scan_result.get('benchmark_plain') else 'Off'} · "
                f"Completed: {display_time(scan_result.get('completed_at'))} · "
                f"Checks: {scan_result.get('checked', 0)}"
            )
            results = pd.DataFrame(scan_result.get("results", []))
            if not results.empty:
                results["Network path"] = results["result"].map(
                    {"open": "Reachable", "refused": "Reachable", "blocked": "Blocked"}
                )
                results["Service"] = results["result"].map(
                    {"open": "Listening", "refused": "No listener", "blocked": "Not reached"}
                )
                source_options = ["All devices"] + sorted(results["source"].unique().tolist())
                source_filter = st.selectbox("Source device", source_options, key="scan_source_filter")
                if source_filter != "All devices":
                    results = results[results["source"] == source_filter]
                st.dataframe(
                    results[["source", "destination", "ip", "protocol", "port", "Network path", "Service"]],
                    use_container_width=True,
                    hide_index=True,
                )
                reachable = int((results["Network path"] == "Reachable").sum())
                blocked = int((results["Network path"] == "Blocked").sum())
                listening = int((results["Service"] == "Listening").sum())
                m1, m2, m3 = st.columns(3)
                m1.metric("Reachable paths", reachable)
                m2.metric("Blocked paths", blocked)
                m3.metric("Ports with listeners", listening)
            for error in scan_result.get("errors", []):
                st.warning(error)

    st.divider()
    st.subheader("Operational details")
    events_tab, blocked_tab, telemetry_tab, firewall_tab = st.tabs(
        ["Security events", "Blocked attempts", "Telemetry", "Firewall rules"]
    )

    events = query(
        "SELECT ts, source, device, category, severity, message, policy_mode "
        "FROM events ORDER BY id DESC LIMIT 500"
    )
    with events_tab:
        if not events.empty:
            events.insert(0, "Time", pd.to_datetime(events.pop("ts"), unit="s"))
            events.insert(1, "Policy mode", events.pop("policy_mode").map(policy_label))
        st.dataframe(events, use_container_width=True, hide_index=True)

    with blocked_tab:
        blocked_events = query(
            "SELECT ts, device, severity, message, policy_mode FROM events "
            "WHERE category='blocked' ORDER BY id DESC LIMIT 500"
        )
        if not blocked_events.empty:
            blocked_events.insert(0, "Time", pd.to_datetime(blocked_events.pop("ts"), unit="s"))
            blocked_events.insert(1, "Policy mode", blocked_events.pop("policy_mode").map(policy_label))
        st.dataframe(blocked_events, use_container_width=True, hide_index=True)

    with telemetry_tab:
        telemetry = query(
            "SELECT ts, device, topic, payload, policy_mode FROM telemetry ORDER BY id DESC LIMIT 300"
        )
        if not telemetry.empty:
            temperatures = []
            for row in telemetry.itertuples(index=False):
                try:
                    value = json.loads(row.payload).get("temp")
                except (json.JSONDecodeError, AttributeError):
                    continue
                if (row.device == "sensor_A" or "/sensor_A/" in row.topic) and isinstance(value, (int, float)):
                    temperatures.append({
                        "Time": pd.to_datetime(row.ts, unit="s"),
                        "Temperature": value,
                        "Policy mode": policy_label(row.policy_mode),
                    })
            if temperatures:
                chart_data = pd.DataFrame(temperatures).pivot_table(
                    index="Time", columns="Policy mode", values="Temperature", aggfunc="mean"
                ).sort_index()
                st.subheader("Sensor temperature over time")
                st.caption("Separate lines show temperature samples recorded under each policy mode.")
                st.line_chart(chart_data)
            else:
                st.info("Waiting for sensor_A temperature samples.")
            telemetry.insert(0, "Time", pd.to_datetime(telemetry.pop("ts"), unit="s"))
            telemetry.insert(1, "Policy mode", telemetry.pop("policy_mode").map(policy_label))
        st.dataframe(telemetry, use_container_width=True, hide_index=True)

    with firewall_tab:
        ruleset = Path("/app/data/ruleset.nft")
        if ruleset.exists():
            st.code(ruleset.read_text(encoding="utf-8"), language="text")
        else:
            st.info("The gateway has not generated a ruleset yet.")


render_dashboard()
