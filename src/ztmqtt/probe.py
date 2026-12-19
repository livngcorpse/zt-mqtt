"""Attack / test tool, run INSIDE a device container:  docker compose exec sensor_A python -m ztmqtt.probe ...
Prints one JSON line so tests can parse it.
  connect  [--user U --password P] [--plain]      try an MQTT login
  publish  --topic T --payload X [--user --password]   try to publish (uses the device's own credentials by default)
  scan     [--ports 22,80,...]                    try to open TCP connections to every other device (lateral movement)
"""
import argparse, json, os, socket, threading, time
from concurrent.futures import ThreadPoolExecutor

from .common import load_inventory, mqtt_client, mqtt_target

NAME = os.environ.get("DEVICE_NAME", "?")


def mqtt_try(user, pw, plain, topic=None, payload=None, timeout=6.0):
    done, res = threading.Event(), {"connected": False, "reason": "timeout"}
    c = mqtt_client(f"probe-{NAME}-{int(time.time()*1000)%100000}", user, pw, tls=not plain)
    t0 = time.time()

    def on_connect(cl, ud, fl, rc, pr):
        res.update(connected=not rc.is_failure, reason=str(rc), connect_ms=round((time.time() - t0) * 1000, 1))
        if not rc.is_failure and topic:
            cl.publish(topic, payload or "", qos=1)
            res["published"] = True
        done.set() if not (topic and not rc.is_failure) else None

    def on_publish(cl, ud, mid, rc, pr):
        done.set()

    def on_disc(cl, ud, fl, rc, pr):
        if not res["connected"]:
            done.set()

    c.on_connect, c.on_publish, c.on_disconnect = on_connect, on_publish, on_disc
    c.reconnect_delay_set(100, 100)                  # don't retry-loop during a probe
    host, port = mqtt_target(tls=not plain)
    try:
        c.connect_async(host, port, keepalive=10)
        c.loop_start()
        done.wait(timeout)
    except Exception as e:
        res["reason"] = f"exception: {e}"
    finally:
        c.loop_stop()
        try: c.disconnect()
        except Exception: pass
    return res


def tcp_try(ip, port, timeout=0.8):
    s = socket.socket(); s.settimeout(timeout)
    try:
        s.connect((ip, port)); return "open"
    except ConnectionRefusedError:
        return "refused"          # packet reached the host -> the network path is OPEN (port just closed)
    except OSError:
        return "blocked"          # timeout / unreachable -> dropped by the firewall
    finally:
        s.close()


def scan(ports):
    inv = load_inventory()
    jobs = [(n, d["ip"], p) for n, d in inv["devices"].items() if n != NAME for p in ports]
    with ThreadPoolExecutor(32) as ex:
        results = list(ex.map(lambda j: (j, tcp_try(j[1], j[2])), jobs))
    checks = [{"device": j[0], "ip": j[1], "port": j[2], "result": r} for j, r in results]
    reach = [r for r in checks if r["result"] in ("open", "refused")]
    return {"from": NAME, "checked": len(jobs), "path_open": len(reach), "reachable": reach, "results": checks}


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    for n in ("connect", "publish"):
        p = sub.add_parser(n)
        p.add_argument("--user", default=os.environ.get("MQTT_USER", NAME))
        p.add_argument("--password", default=os.environ.get("MQTT_PASS", ""))
        p.add_argument("--plain", action="store_true")
        if n == "publish":
            p.add_argument("--topic", required=True); p.add_argument("--payload", default="x")
    s = sub.add_parser("scan"); s.add_argument("--ports", default="22,80,554,1883,8883")
    a = ap.parse_args()
    if a.cmd == "connect":
        out = mqtt_try(a.user, a.password, a.plain)
    elif a.cmd == "publish":
        out = mqtt_try(a.user, a.password, a.plain, a.topic, a.payload)
    else:
        out = scan([int(x) for x in a.ports.split(",")])
    print(json.dumps(out))


if __name__ == "__main__":
    main()
