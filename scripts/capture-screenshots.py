"""Capture the README screenshots of the lab web UIs with headless Chrome (DevTools Protocol).

usage: python capture-screenshots.py [NAME ...] [--out DIR] [--list]

Logs in with the credentials in ../.env, opens each view, waits for it to render and saves a PNG
(default docs/img/ui-<name>.png). Chrome must be installed; nothing else is needed (websockets + Pillow).
Review every image before committing it: the pages show lab IPs and account names, never passwords, but a
view can change between versions.
"""
import asyncio
import base64
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

import websockets

sys.stdout.reconfigure(encoding="utf-8")
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
CHROME = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
W, H = 1600, 900


def env():
    out = {}
    for line in open(os.path.join(REPO, ".env"), encoding="utf-8"):
        if "=" in line and not line.startswith("#"):
            k, v = line.strip().split("=", 1)
            out[k] = v
    return out


class Page:
    def __init__(self, ws):
        self.ws, self.n, self.events = ws, 0, []

    async def call(self, method, **params):
        self.n += 1
        mid = self.n
        await self.ws.send(json.dumps({"id": mid, "method": method, "params": params}))
        while True:
            msg = json.loads(await asyncio.wait_for(self.ws.recv(), 60))
            if msg.get("id") == mid:
                if "error" in msg:
                    raise RuntimeError(f"{method}: {msg['error']}")
                return msg.get("result", {})
            self.events.append(msg)

    async def js(self, expr, await_promise=True):
        r = await self.call("Runtime.evaluate", expression=expr, awaitPromise=await_promise, returnByValue=True)
        return r.get("result", {}).get("value")

    async def goto(self, url, settle=4.0):
        await self.call("Page.navigate", url=url)
        await self.wait_for("document.readyState === 'complete'", 30)
        await asyncio.sleep(settle)

    async def wait_for(self, expr, timeout=30):
        t0 = time.time()
        while time.time() - t0 < timeout:
            try:
                if await self.js(f"(()=>{{try{{return !!({expr})}}catch(e){{return false}}}})()", False):
                    return True
            except Exception:  # noqa: BLE001 (page navigating)
                pass
            await asyncio.sleep(0.5)
        return False

    async def fill(self, selector, value):
        # React/Vue inputs ignore plain .value assignment: use the native setter and fire input events
        await self.js(f"""(()=>{{const el=document.querySelector({json.dumps(selector)});
            const set=Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set;
            set.call(el,{json.dumps(value)});el.dispatchEvent(new Event('input',{{bubbles:true}}));
            el.dispatchEvent(new Event('change',{{bubbles:true}}));return true}})()""", False)

    async def shot(self, path):
        r = await self.call("Page.captureScreenshot", format="png", captureBeyondViewport=False)
        with open(path, "wb") as f:
            f.write(base64.b64decode(r["data"]))
        print("saved", os.path.relpath(path, REPO))


# ---------- views ----------

async def wazuh_login(p, e):
    await p.goto("https://10.10.30.10/app/login", 3)
    await p.fill("input[data-test-subj='user-name']", e["WAZUH_DASHBOARD_USER"])
    await p.fill("input[data-test-subj='password']", e["WAZUH_DASHBOARD_PASSWORD"])
    await p.js("document.querySelector(\"button[data-test-subj='submit']\").click()", False)
    await p.wait_for("!location.pathname.includes('/login')", 30)
    await asyncio.sleep(3)


async def v_wazuh_alerts(p, e, out):
    await wazuh_login(p, e)
    q = ("/app/data-explorer/discover#?_a=(discover:(columns:!(agent.name,rule.id,rule.level,rule.description),"
         "isDirty:!f,sort:!()),metadata:(indexPattern:'wazuh-alerts-*',view:discover))"
         "&_g=(filters:!(),refreshInterval:(pause:!t,value:0),time:(from:now-14d,to:now))"
         "&_q=(filters:!(),query:(language:kuery,query:'rule.groups:soclab and rule.level >= 10 and not agent.name:wazuh-server'))")
    await p.goto("https://10.10.30.10" + q, 12)
    await p.shot(out)


async def v_wazuh_mitre(p, e, out):
    await wazuh_login(p, e)
    await p.goto("https://10.10.30.10/app/mitre-attack#/overview/?tab=mitre&tabView=dashboard"
                 "&_g=(time:(from:now-14d,to:now))", 15)
    await p.shot(out)


async def v_wazuh_agents(p, e, out):
    await wazuh_login(p, e)
    await p.goto("https://10.10.30.10/app/endpoints-summary#/agents-preview", 10)
    await p.shot(out)


async def iris_login(p, e):
    await p.goto("https://10.10.30.20/login", 3)
    await p.fill("input[name='username']", "administrator")
    await p.fill("input[name='password']", e["IRIS_ADMIN_PASSWORD"])
    await p.js("(document.querySelector(\"button[type='submit'],input[type='submit']\")).click()", False)
    await p.wait_for("!location.pathname.includes('/login')", 30)
    await asyncio.sleep(3)


async def v_iris_cases(p, e, out):
    await iris_login(p, e)
    await p.goto("https://10.10.30.20/manage/cases?cid=1", 8)
    await p.js("""(() => { const b = [...document.querySelectorAll('a,button,label,span')]
        .find(x => x.textContent.trim() === 'All'); if (b) b.click(); return !!b; })()""", False)
    await asyncio.sleep(4)
    await p.shot(out)


async def v_iris_case(p, e, out):
    await iris_login(p, e)
    await p.goto("https://10.10.30.20/case?cid=" + e.get("_IRIS_CASE", "101"), 8)
    await p.shot(out)


async def v_kuma(p, e, out):
    await p.goto("http://10.10.30.20:3005/dashboard", 4)
    if await p.wait_for("document.querySelector('input#floatingInput')", 10):
        await p.fill("input#floatingInput", e["UPTIME_KUMA_USER"])
        await p.fill("input#floatingPassword", e["UPTIME_KUMA_PASSWORD"])
        await p.js("document.querySelector(\"button[type='submit']\").click()", False)
        await asyncio.sleep(6)
    await p.goto("http://10.10.30.20:3005/dashboard", 8)
    await p.shot(out)


async def v_velociraptor(p, e, out):
    auth = base64.b64encode(f"{e['VELOCIRAPTOR_ADMIN_USER']}:{e['VELOCIRAPTOR_ADMIN_PASSWORD']}".encode()).decode()
    await p.call("Network.enable")
    await p.call("Network.setExtraHTTPHeaders", headers={"Authorization": "Basic " + auth})
    await p.goto("https://10.10.30.20:8889/app/index.html", 6)
    await p.js("""(() => { const i = document.querySelector('input[placeholder*="earch"]');
        if (!i) return false;
        const set = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
        set.call(i, 'all'); i.dispatchEvent(new Event('input', {bubbles: true}));
        const b = i.parentElement.parentElement.querySelector('button'); if (b) b.click();
        return true; })()""", False)
    await asyncio.sleep(6)
    await p.shot(out)
    await p.call("Network.setExtraHTTPHeaders", headers={})


async def v_suricata(p, e, out):
    await p.goto("https://10.10.30.254/", 3)
    await p.fill("#usernamefld", "root")
    await p.fill("#passwordfld", e["OPNSENSE_ROOT_PASSWORD"])
    await p.js("document.querySelector(\"button[name='login']\").click()", False)
    await asyncio.sleep(5)
    await p.goto("https://10.10.30.254/ui/ids#alerts", 10)
    await p.shot(out)


VIEWS = {
    "wazuh-alerts": v_wazuh_alerts,
    "wazuh-mitre": v_wazuh_mitre,
    "wazuh-agents": v_wazuh_agents,
    "iris-cases": v_iris_cases,
    "iris-case": v_iris_case,
    "kuma": v_kuma,
    "velociraptor": v_velociraptor,
    "suricata": v_suricata,
}


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


async def run(names, outdir):
    e = env()
    port = free_port()
    prof = tempfile.mkdtemp(prefix="soclab-shot-")
    proc = subprocess.Popen([CHROME, "--headless=new", f"--remote-debugging-port={port}", f"--user-data-dir={prof}",
                             "--ignore-certificate-errors", f"--window-size={W},{H}", "--hide-scrollbars",
                             "--no-first-run", "--no-default-browser-check", "--lang=en-US", "about:blank"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(50):
            try:
                tabs = json.load(urllib.request.urlopen(f"http://127.0.0.1:{port}/json"))
                break
            except OSError:
                time.sleep(0.2)
        page_ws = next(t["webSocketDebuggerUrl"] for t in tabs if t["type"] == "page")
        async with websockets.connect(page_ws, max_size=64 * 1024 * 1024) as ws:
            p = Page(ws)
            await p.call("Page.enable")
            await p.call("Emulation.setDeviceMetricsOverride", width=W, height=H, deviceScaleFactor=1, mobile=False)
            for name in names:
                try:
                    await VIEWS[name](p, e, os.path.join(outdir, f"ui-{name}.png"))
                except Exception as ex:  # noqa: BLE001
                    print(f"FAILED {name}: {type(ex).__name__}: {ex}")
    finally:
        proc.terminate()
        try:
            proc.wait(10)
        except subprocess.TimeoutExpired:
            proc.kill()
        shutil.rmtree(prof, ignore_errors=True)


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if "--list" in sys.argv:
        print("\n".join(VIEWS))
        return 0
    outdir = sys.argv[sys.argv.index("--out") + 1] if "--out" in sys.argv else os.path.join(REPO, "docs", "img")
    if "--out" in sys.argv:
        args = [a for a in args if a != outdir]
    os.makedirs(outdir, exist_ok=True)
    asyncio.run(run(args or list(VIEWS), outdir))
    return 0


if __name__ == "__main__":
    sys.exit(main())
