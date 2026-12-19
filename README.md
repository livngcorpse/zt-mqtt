# Zero-Trust Secure MQTT + Micro-Segmentation Framework (software simulation)

JNTU-GV CE Vizianagaram · IV B.Tech IT · Batch 1 · Mentor: Dr W. Anil

Layer 1 **Secure MQTT** (per-device password, TLS, default-deny Mosquitto ACLs) +
Layer 2 **Zero Trust** (Python policy engine -> nftables, quarantine) + Layer 3 **Monitoring** (SQLite + Streamlit).

```
 sensor_A   camera_1   actuator_A   monitor      each device lives in its OWN subnet (10.10.N.0/24)
    |          |           |           |
    +----------+-----[ gateway ]-------+---- broker (Mosquitto, TLS 8883)      gateway = nftables + policy engine
                     (only router)     +---- logger (UDP 5140 + broker log -> SQLite) <- dashboard (Streamlit :8501)
```
Devices can only reach each other through `gateway`, whose firewall is generated from `config/` by `src/ztmqtt/nft.py`.
"Compromised" = quarantine rules: device can only send log datagrams to `logger`; existing sessions are cut.

## Quick start (needs Docker Desktop / Docker Engine with compose v2 + Python 3.9+)
```bash
git clone https://github.com/Sai-rupini/zt-mqtt-iot.git && cd zt-mqtt-iot
pip install -r requirements.txt
python scripts/setup.py              # certs, passwords, ACLs  (-> generated/, never committed)
docker compose up --build -d         # first build takes a few minutes
docker compose ps                    # all 8 services "running"
```
Open **http://localhost:8501** - you should see 6 devices, telemetry arriving, events filling up.
Windows: use Docker Desktop with the WSL2 backend; run commands in PowerShell or WSL.

## Optional enhanced dashboard

The alternative dashboard runs beside the original at **http://localhost:8502**. It includes Devices, Quarantine, and Reachability tabs, followed by Security events, Blocked attempts, Telemetry, and Firewall rules.

On Windows, after running `python scripts/setup.py`, start the core stack, add-on dashboard, and host-side scan runner together from PowerShell:

```powershell
.\scripts\start_demo.ps1
```

The launcher keeps the runner in the background and records its logs in `data/dashboard_v2/`. The host-side runner uses the local Docker CLI to execute fixed reachability probes inside the simulated device containers; the dashboard itself is not given Docker socket access. Scans check TCP ports 22, 80, 554, 1883, and 8883 between simulated devices. UDP/5140 logging to the logger is intentionally not probed.

The related scripts are:

* `scripts/setup.py` generates the certificates, device credentials, and broker configuration.
* `scripts/start_demo.ps1` builds and starts the full Compose stack, then launches the runner in the background.
* `scripts/reachability_runner.py` processes dashboard scan requests and reports container health; `start_demo.ps1` starts it automatically on Windows.
* `scripts/stop_demo.ps1` stops the runner and project containers without deleting generated files or data.

Open **http://localhost:8502** for the enhanced dashboard or **http://localhost:8501** for the original.

In the enhanced dashboard, **Benchmark: allow plain MQTT** toggles a Zero Trust exception for monitor-to-broker TCP port 1883 (non-TLS MQTT); with it off, that path is blocked and devices use TLS on port 8883. In Flat mode the broad allow policy already permits network paths, so the benchmark toggle does not meaningfully change reachability. Changing the policy or toggle clears the previous reachability results and requests a fresh scan; event history is retained.

Operational event, blocked-attempt, and telemetry rows show the policy mode active when each record was written. Records already present before this field was added display as **Unknown**. The Telemetry tab also plots sensor temperature over time with separate lines for Flat and Zero Trust samples.

Stop the runner and all project containers with:

```powershell
.\scripts\stop_demo.ps1
```

On other operating systems, start the stack with `docker compose -f docker-compose.yml -f docker-compose.dashboard-v2.yml up --build -d`, then run `python scripts/reachability_runner.py` in a separate terminal.

## Run everything the panel will see
```bash
python tests/run_scenarios.py        # 7 scenarios + measurements -> results/report.md
pytest -q tests/test_nft.py tests/test_probe.py tests/test_policy_mode_telemetry.py  # unit tests, no Docker needed
```
Manual demo: in the dashboard click **Mark compromised** on `camera_1`, then
`docker exec camera_1 python -m ztmqtt.probe scan` (nothing reachable) and see the *Blocked attempts* tab.

## Handy commands
| What | Command |
|---|---|
| Logs of a service | `docker compose logs -f gateway` |
| Event log from terminal | `docker exec dashboard python -m ztmqtt.cli events 30` |
| Mark / restore device | `docker exec dashboard python -m ztmqtt.cli compromise camera_1` / `restore camera_1` |
| Flat vs Zero-Trust | `... cli mode flat` / `... cli mode zero_trust` |
| Attack from a device | `docker exec sensor_A python -m ztmqtt.probe scan` |
| Wrong login | `docker exec sensor_A python -m ztmqtt.probe connect --password bad` |
| Active firewall rules | `docker exec gateway nft list ruleset` |
| Wireshark capture | `data/captures/mqtt.pcap` after run_scenarios (open in Wireshark) |
| Stop / wipe | `docker compose down` / `docker compose down -v && rm -rf data generated` |

## Where to change things
* Add a device: `config/inventory.yaml` (+ a service and a network in `docker-compose.yml`), then `python scripts/setup.py`.
* Change who may talk to whom / which topics: `config/policies.yaml`, re-run setup, `docker compose up -d`.
* Firewall logic: `src/ztmqtt/nft.py` (tested in `tests/test_nft.py`). Engine loop: `policy_engine.py`.

## Troubleshooting
* **Broker restarts / "Unable to open pwfile"** -> run `python scripts/setup.py`, then `docker compose up -d --force-recreate broker`.
* **Devices never connect** -> `docker compose logs gateway` (nft errors?). `docker exec gateway nft list ruleset` must show table `ztfw`.
* **Nothing on dashboard** -> `ls data/` must contain `zt.db`; check `docker compose logs logger`.
* **Linux SELinux** -> add `:z` to the volume mounts in compose.


