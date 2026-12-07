"""Minimal OPNsense web-GUI client: login, download config, restore config.

usage: python opn.py download OUT.xml
       python opn.py restore IN.xml
       python opn.py form PAGE         (print form fields of a page, for debugging)
       python opn.py halt now          (clean power-off of FW01)
       python opn.py api PATH [JSON]   (GET /api/PATH, or POST JSON; JSON may be @file)
"""
import os
import re
import sys

import requests
import urllib3

urllib3.disable_warnings()
BASE = "https://10.10.30.254"
ENV = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".env")


def password() -> str:
    for line in open(ENV, encoding="utf-8"):
        if line.startswith("OPNSENSE_ROOT_PASSWORD="):
            return line.split("=", 1)[1].strip()
    raise SystemExit("password not found in .env")


def csrf(html: str) -> dict:
    m = re.search(r'<input type="hidden" name="([^"]+)" value="([^"]+)" autocomplete="new-password" />', html) \
        or re.search(r'name="([A-Za-z0-9]+)" value="([A-Za-z0-9]{20,})"', html)
    if not m:
        raise SystemExit("CSRF token not found")
    return {m.group(1): m.group(2)}


def session() -> requests.Session:
    s = requests.Session()
    s.verify = False
    s.headers["Connection"] = "close"
    page = s.get(f"{BASE}/").text
    data = {"usernamefld": "root", "passwordfld": password(), "login": "1", **csrf(page)}
    r = s.post(f"{BASE}/", data=data)
    if "usernamefld" in r.text and "logout" not in r.text.lower():
        raise SystemExit("login failed")
    return s


def api_token(s: requests.Session) -> str:
    page = s.get(f"{BASE}/ui/core/dashboard").text
    return re.search(r'"X-CSRFToken", "([^"]+)"', page).group(1)


def api(s: requests.Session, path: str, body=None):
    """GET /api/PATH, or POST BODY (dict) as JSON. Returns parsed JSON or text."""
    url = f"{BASE}/api/{path.lstrip('/')}"
    if body is None:
        r = s.get(url)
    else:
        r = s.post(url, json=body, headers={"X-CSRFToken": api_token(s)})
    try:
        return r.json()
    except ValueError:
        return r.text


def main() -> None:
    cmd, arg = sys.argv[1], sys.argv[2]
    s = session()
    if cmd == "api":
        import json
        body = None
        if len(sys.argv) > 3:
            raw = sys.argv[3]
            body = json.load(open(raw[1:], encoding="utf-8")) if raw.startswith("@") else json.loads(raw)
        print(json.dumps(api(s, arg, body), indent=1, ensure_ascii=False))
    elif cmd == "form":
        html = s.get(f"{BASE}/{arg}").text
        for tag in re.findall(r"<(?:input|select|button|textarea)[^>]*>", html):
            print(tag[:200])
    elif cmd == "halt":  # clean power-off (arg is ignored, e.g. "now")
        print(api(s, "core/system/halt", {}))
    elif cmd == "download":
        page = s.get(f"{BASE}/diag_backup.php").text
        r = s.post(f"{BASE}/diag_backup.php", data={"download": "Download configuration", **csrf(page)})
        if not r.text.lstrip().startswith("<?xml"):
            raise SystemExit("download failed: " + r.text[:300])
        open(arg, "w", encoding="utf-8", newline="\n").write(r.text)
        print("saved", arg, len(r.text), "bytes")
    elif cmd == "restore":
        page = s.get(f"{BASE}/diag_backup.php").text
        data = {"restore": "Restore configuration", "rebootafterrestore": "on", "keepconsole": "on",
                "flush_history": "on", **csrf(page)}
        files = {"conffile": ("config.xml", open(arg, "rb"), "text/xml")}
        r = s.post(f"{BASE}/diag_backup.php", data=data, files=files)
        msgs = re.findall(r'class="alert[^"]*"[^>]*>(.*?)</div>', r.text, re.S)
        print("status", r.status_code, [re.sub(r"<[^>]+>|\s+", " ", m).strip()[:200] for m in msgs])
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main()
