"""Turn the SSH service of FW01 on or off (System > Settings > Administration).

usage: python opnsense-ssh.py status
       python opnsense-ssh.py enable     (listen on LAN/SOC only, root login with password)
       python opnsense-ssh.py disable

The page is a legacy form: saving it rewrites every setting on the page. The script
reads all current values first, changes only the SSH fields and posts the rest unchanged.
Then it checks that the web GUI still answers.
"""
import importlib.util
import os
import socket
import sys
from html.parser import HTMLParser

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("opn", os.path.join(HERE, "opnsense-config.py"))
opn = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(opn)

PAGE = "system_advanced_admin.php"
HOST = "10.10.30.254"


class Form(HTMLParser):
    """Collect the current value of every field of the page's form, as a browser would post it."""

    def __init__(self):
        super().__init__()
        self.fields = []          # (name, value) pairs, repeated names allowed
        self._select = None
        self._textarea = None
        self._text = ""

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        name = a.get("name")
        if tag == "input" and name:
            kind = (a.get("type") or "text").lower()
            if kind in ("checkbox", "radio"):
                if "checked" in a:
                    self.fields.append((name, a.get("value", "on")))
            elif kind not in ("submit", "button", "image", "file"):
                self.fields.append((name, a.get("value", "")))
        elif tag == "select" and name:
            self._select = name
        elif tag == "option" and self._select and "selected" in a:
            self.fields.append((self._select, a.get("value", "")))
        elif tag == "textarea" and name:
            self._textarea, self._text = name, ""

    def handle_endtag(self, tag):
        if tag == "select":
            self._select = None
        elif tag == "textarea" and self._textarea:
            self.fields.append((self._textarea, self._text))
            self._textarea = None

    def handle_data(self, data):
        if self._textarea:
            self._text += data


def read_form(s):
    f = Form()
    f.feed(s.get(f"{opn.BASE}/{PAGE}").text)
    return f.fields


def ssh_state(fields):
    d = {}
    for k, v in fields:
        if k in ("enablesshd", "sshdpermitrootlogin", "sshpasswordauth", "sshport", "sshinterfaces[]"):
            d.setdefault(k, []).append(v)
    return d


def port_open(port=22):
    try:
        socket.create_connection((HOST, port), timeout=3).close()
        return True
    except OSError:
        return False


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "status"
    s = opn.session()
    fields = read_form(s)
    if cmd == "status":
        print(ssh_state(fields), "| port 22 open:", port_open())
        return
    ssh_keys = ("enablesshd", "sshdpermitrootlogin", "sshpasswordauth", "sshinterfaces[]")
    fields = [(k, v) for k, v in fields if k not in ssh_keys]
    if cmd == "enable":
        fields += [("enablesshd", "yes"), ("sshdpermitrootlogin", "yes"),
                   ("sshpasswordauth", "yes"), ("sshinterfaces[]", "lan")]
    elif cmd != "disable":
        raise SystemExit(__doc__)
    fields.append(("Submit", "Save"))
    r = s.post(f"{opn.BASE}/{PAGE}", data=fields)
    print("post", r.status_code)
    after = read_form(opn.session())
    print("now:", ssh_state(after))
    import time
    for _ in range(10):
        if port_open() == (cmd == "enable"):
            break
        time.sleep(3)
    print("port 22 open:", port_open())
    print("web GUI answers:", opn.session() is not None)


if __name__ == "__main__":
    main()
