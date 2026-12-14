"""Install Uptime Kuma on SOAR01 and sync its monitors from ops/assets.yaml (OPS O4).

usage: python setup-uptime-kuma.py            install/update the container, then sync
       python setup-uptime-kuma.py sync       only sync admin, chat notification and monitors
       python setup-uptime-kuma.py status     list monitors with their last state and 24 h uptime

What sync does (idempotent, matched by monitor name):
  - first run: creates the admin user (UPTIME_KUMA_USER / UPTIME_KUMA_PASSWORD in .env; a
    random password is generated and written to .env if missing)
  - chat notification "SOC chat" (Discord, CHAT_WEBHOOK_URL), default for every monitor
  - one monitor per entry in the `uptime:` list of each asset in ops/assets.yaml
  - monitors of an asset with `maintenance:` set are paused, the others resumed
  - push monitor "Health check heartbeat": soc-healthcheck.py --scheduled pushes after every
    run; no push for 35 min = the scheduled check died. Push URL goes to .env
    (UPTIME_KUMA_PUSH_HEALTHCHECK).
Monitors are added or edited, never deleted: remove a retired one in the web UI and in assets.yaml.

Uptime Kuma 1.23 has no REST API for monitors; it is driven over socket.io (Engine.IO v4)
with the websockets package. Web UI: http://10.10.30.20:3005 (SOC zone only).
"""
import asyncio
import json
import os
import secrets
import sys
import time

import requests
import websockets
import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from labssh import connect, env, run  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COMPOSE = os.path.join(REPO, "configs", "soar01", "uptime-kuma", "docker-compose.yml")
ASSETS = os.path.join(REPO, "ops", "assets.yaml")
ENV_FILE = os.path.join(REPO, ".env")
BASE = "http://10.10.30.20:3005"
WS = "ws://10.10.30.20:3005/socket.io/?EIO=4&transport=websocket"
NOTIFY_NAME = "SOC chat"
PUSH_NAME = "Health check heartbeat"
PUSH_INTERVAL = 35 * 60          # health check runs every 15 min; two missed runs = down
INTERVAL, RETRY, MAXRETRIES = 60, 30, 2   # a target is down after ~2 failed retries (~2 min)


class Kuma:
    """Minimal socket.io client: emit with ack, collect pushed events."""

    def __init__(self, ws):
        self.ws, self.ack_id, self.acks, self.events = ws, 0, {}, {}
        self.all = {}                 # event name -> list of argument lists (per-monitor events)
        self.reader = asyncio.create_task(self._read())

    @classmethod
    async def open(cls):
        ws = await websockets.connect(WS, max_size=None, open_timeout=15)
        await ws.recv()               # Engine.IO open packet
        await ws.send("40")           # socket.io connect, default namespace
        k = cls(ws)
        await k.wait_event("_connected")
        return k

    async def _read(self):
        async for msg in self.ws:
            if msg == "2":
                await self.ws.send("3")
            elif msg.startswith("40"):
                self.events["_connected"] = True
            elif msg.startswith("43"):
                i = 2
                while msg[i].isdigit():
                    i += 1
                fut = self.acks.pop(int(msg[2:i]), None)
                if fut and not fut.done():
                    fut.set_result(json.loads(msg[i:])[0])
            elif msg.startswith("42"):
                name, *args = json.loads(msg[2:])
                self.events[name] = args[0] if args else None
                self.all.setdefault(name, []).append(args)

    async def wait_event(self, name, timeout=15):
        end = time.time() + timeout
        while name not in self.events:
            if time.time() > end:
                raise TimeoutError(f"no {name} event from Uptime Kuma")
            await asyncio.sleep(0.1)
        return self.events[name]

    async def call(self, event, *args, timeout=30):
        self.ack_id += 1
        fut = asyncio.get_running_loop().create_future()
        self.acks[self.ack_id] = fut
        await self.ws.send(f"42{self.ack_id}" + json.dumps([event, *args]))
        return await asyncio.wait_for(fut, timeout)

    async def close(self):
        self.reader.cancel()
        await self.ws.close()


def set_env(key: str, value: str):
    lines = open(ENV_FILE, encoding="utf-8").read().splitlines()
    lines = [x for x in lines if not x.startswith(key + "=")] + [f"{key}={value}"]
    with open(ENV_FILE, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")


def targets() -> list[dict]:
    data = yaml.safe_load(open(ASSETS, encoding="utf-8"))
    out = []
    for a in data["assets"]:
        for t in a.get("uptime") or []:
            out.append(dict(t, asset=a["name"], maintenance=bool(a.get("maintenance"))))
    return out


def monitor_body(t: dict, notif_id: int) -> dict:
    m = {"name": t["name"], "type": t["type"], "interval": INTERVAL, "retryInterval": RETRY,
         "maxretries": MAXRETRIES, "resendInterval": 0, "upsideDown": False, "active": True,
         "notificationIDList": {str(notif_id): True}, "accepted_statuscodes": ["200-299"],
         "ignoreTls": bool(t.get("ignore_tls")), "expiryNotification": bool(t.get("cert_expiry")),
         "maxredirects": 10, "method": "GET", "timeout": 24, "description": f"asset {t['asset']}",
         "kafkaProducerBrokers": [], "kafkaProducerSaslOptions": {"mechanism": "None"},
         "packetSize": 56, "dns_resolve_type": "A", "dns_resolve_server": "1.1.1.1", "port": None,
         "hostname": None, "url": "https://", "keyword": None, "invertKeyword": False}
    if t["type"] in ("http", "keyword"):
        m["url"] = t["url"]
        if t["type"] == "keyword":
            m["keyword"] = t["keyword"]
    elif t["type"] == "port":
        m["hostname"], m["port"] = t["hostname"], int(t["port"])
    elif t["type"] == "dns":
        m["hostname"], m["dns_resolve_server"], m["port"] = t["hostname"], t["server"], 53
    elif t["type"] == "push":
        m["pushToken"] = t["pushToken"]
        m["interval"], m["maxretries"] = PUSH_INTERVAL, 0
    else:
        raise ValueError(f"unknown uptime type {t['type']} for {t['name']}")
    return m


async def sync() -> int:
    e = env()
    user = e.get("UPTIME_KUMA_USER") or "socadmin"
    pw = e.get("UPTIME_KUMA_PASSWORD")
    if not pw:
        pw = secrets.token_urlsafe(18)
        set_env("UPTIME_KUMA_USER", user)
        set_env("UPTIME_KUMA_PASSWORD", pw)
        print("admin password generated and saved to .env (UPTIME_KUMA_PASSWORD)")
    k = await Kuma.open()
    try:
        if await k.call("needSetup"):
            r = await k.call("setup", user, pw)
            print("setup admin:", r.get("ok"), r.get("msg", ""))
        r = await k.call("login", {"username": user, "password": pw, "token": ""})
        if not r.get("ok"):
            print("login failed:", r.get("msg"))
            return 1
        notifs = await k.wait_event("notificationList")
        monitors = await k.wait_event("monitorList")

        # chat notification (webhook stays in .env and in Kuma's database on SOAR01)
        hook = e.get("CHAT_WEBHOOK_URL", "")
        notif = next((n for n in notifs if n["name"] == NOTIFY_NAME), None)
        body = {"name": NOTIFY_NAME, "type": "discord", "isDefault": True,
                "discordWebhookUrl": hook, "discordUsername": "Uptime Kuma (SOC lab)",
                "applyExisting": True}
        r = await k.call("addNotification", body, notif["id"] if notif else None)
        print(("updated" if notif else "added"), "notification", NOTIFY_NAME, r.get("ok"))
        notif_id = notif["id"] if notif else r.get("id")
        if not notif_id:
            notifs = (await k.wait_event("notificationList"))
            notif_id = next(n["id"] for n in notifs if n["name"] == NOTIFY_NAME)

        by_name = {m["name"]: m for m in monitors.values()}
        want = targets()
        push = by_name.get(PUSH_NAME)
        token = (push or {}).get("pushToken") or secrets.token_urlsafe(24)[:32]
        want.append({"name": PUSH_NAME, "type": "push", "pushToken": token, "asset": "laptop"})
        for t in want:
            m = monitor_body(t, notif_id)
            old = by_name.get(t["name"])
            if old:
                m["id"] = old["id"]
                r = await k.call("editMonitor", m)
                print(f"  edit {t['name']}: {r.get('ok')} {r.get('msg', '') if not r.get('ok') else ''}")
            else:
                r = await k.call("add", m)
                print(f"  add  {t['name']}: {r.get('ok')} {r.get('msg', '') if not r.get('ok') else ''}")
        # assets in planned maintenance (assets.yaml, scripts/wazuh-maintenance.py): pause
        monitors = await k.wait_event("monitorList")
        by_name = {m["name"]: m for m in monitors.values()}
        for t in want:
            m = by_name.get(t["name"])
            if not m:
                continue
            if t.get("maintenance") and m["active"]:
                r = await k.call("pauseMonitor", m["id"])
                print(f"  pause {t['name']} (asset {t['asset']} in maintenance): {r.get('ok')}")
            elif not t.get("maintenance") and not m["active"]:
                r = await k.call("resumeMonitor", m["id"])
                print(f"  resume {t['name']}: {r.get('ok')}")
        set_env("UPTIME_KUMA_PUSH_HEALTHCHECK", f"{BASE}/api/push/{token}")
        print(f"{len(want)} monitors in sync; push URL saved to .env (UPTIME_KUMA_PUSH_HEALTHCHECK)")
        return 0
    finally:
        await k.close()


async def snapshot() -> list[dict]:
    """Per monitor: name, active, last state/time/message, uptime 24 h and 30 days (720 h)."""
    e = env()
    k = await Kuma.open()
    try:
        r = await k.call("login", {"username": e["UPTIME_KUMA_USER"],
                                   "password": e["UPTIME_KUMA_PASSWORD"], "token": ""})
        if not r.get("ok"):
            raise RuntimeError("Uptime Kuma login failed: " + str(r.get("msg")))
        monitors = await k.wait_event("monitorList")
        await k.wait_event("heartbeatList", timeout=20)
        await asyncio.sleep(3)        # one heartbeatList / uptime event per monitor
        beats = {str(a[0]): a[1] for a in k.all.get("heartbeatList", [])}
        upt = {(str(a[0]), a[1]): a[2] for a in k.all.get("uptime", [])}
    finally:
        await k.close()
    state = {0: "DOWN", 1: "UP", 2: "PENDING", 3: "MAINT"}
    out = []
    for m in sorted(monitors.values(), key=lambda x: x["name"]):
        hb = (beats.get(str(m["id"])) or [{}])[-1]
        out.append({"name": m["name"], "active": m["active"],
                    "state": state.get(hb.get("status"), "-") if m["active"] else "PAUSED",
                    "time": (hb.get("time") or "")[:16], "msg": hb.get("msg") or "",
                    "up24": upt.get((str(m["id"]), 24)), "up720": upt.get((str(m["id"]), 720))})
    return out


async def status() -> int:
    pct = lambda v: f"{v * 100:6.2f}%" if v is not None else "     -"  # noqa: E731
    print(f"{'state':7} {'24 h':>7} {'30 d':>7} {'monitor':32} last beat (UTC)")
    for m in await snapshot():
        print(f"{m['state']:7} {pct(m['up24'])} {pct(m['up720'])} {m['name']:32} {m['time']} {m['msg'][:50]}")
    return 0


def install() -> int:
    c, pw = connect("soar01")
    sftp = c.open_sftp()
    data = open(COMPOSE, "rb").read().replace(b"\r\n", b"\n")
    with sftp.open("/tmp/uptime-kuma-compose.yml", "wb") as f:
        f.write(data)
    sftp.close()
    rc = run(c, pw, "sudo bash -c 'mkdir -p /opt/uptime-kuma && "
             "install -m 644 /tmp/uptime-kuma-compose.yml /opt/uptime-kuma/docker-compose.yml && "
             "rm -f /tmp/uptime-kuma-compose.yml && cd /opt/uptime-kuma && docker compose up -d'")
    if rc:
        return rc
    for _ in range(60):
        try:
            if requests.get(BASE, timeout=5).status_code < 500:
                print("Uptime Kuma answers on", BASE)
                return 0
        except requests.RequestException:
            pass
        time.sleep(3)
    print("Uptime Kuma did not answer within 3 min")
    return 1


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    cmd = sys.argv[1] if len(sys.argv) > 1 else "install"
    if cmd == "status":
        return asyncio.run(status())
    if cmd == "install" and install():
        return 1
    return asyncio.run(sync())


if __name__ == "__main__":
    sys.exit(main())
