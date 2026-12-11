"""Turn the SSH service of FW01 on or off (System > Settings > Administration).

usage: python opnsense-ssh.py status
       python opnsense-ssh.py setkey [PUBFILE]   (root's authorized key, default ~/.ssh/soclab_fw01_ed25519.pub)
       python opnsense-ssh.py enable             (listen on LAN/SOC only, root login with key only)
       python opnsense-ssh.py enable --password  (same, password login allowed too)
       python opnsense-ssh.py disable

The private key stays outside the repo (~/.ssh/soclab_fw01_ed25519); labssh.py uses it for fw01.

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
KEY = os.path.expanduser("~/.ssh/soclab_fw01_ed25519")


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
    if cmd == "setkey":
        pub = open(sys.argv[2] if len(sys.argv) > 2 else KEY + ".pub", encoding="ascii").read().strip()
        root = next(u for u in opn.api(s, "auth/user/search")["rows"] if u["name"] == "root")
        print("set:", opn.api(s, f"auth/user/set/{root['uuid']}", {"user": {"authorizedkeys": pub}}))
        # the user manager writes /root/.ssh/authorized_keys only when the user is synced
        import paramiko
        c = paramiko.SSHClient()
        c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            c.connect(HOST, username="root", key_filename=KEY, timeout=10, allow_agent=False, look_for_keys=False)
        except paramiko.AuthenticationException:
            c.connect(HOST, username="root", password=opn.password(), timeout=10, allow_agent=False, look_for_keys=False)
        _, o, _ = c.exec_command("configctl auth sync user root; wc -l /root/.ssh/authorized_keys")
        print(o.read().decode().strip())
        return
    ssh_keys = ("enablesshd", "sshdpermitrootlogin", "sshpasswordauth", "sshinterfaces[]")
    fields = [(k, v) for k, v in fields if k not in ssh_keys]
    if cmd == "enable":
        fields += [("enablesshd", "yes"), ("sshdpermitrootlogin", "yes"), ("sshinterfaces[]", "lan")]
        if "--password" in sys.argv:
            fields.append(("sshpasswordauth", "yes"))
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
