"""Set up unattended SOAR backfill: after the watchdog repairs SOAR01, it replays the alerts
SIEM01 raised while Shuffle was down.

usage: python setup-soar-backfill.py                                 install / update everything
       python setup-soar-backfill.py status
       python setup-soar-backfill.py test <since-utc> <until-utc>     dry path: run the replay once

What it installs:
  SOAR01  /root/.ssh/soar_backfill_rsa       (RSA-3072, SIEM01 runs sshd in FIPS mode which rejects
                                              Ed25519; generated here if missing, never leaves SOAR01)
          updated watchdog (run setup-soar01-watchdog.py afterwards, or this calls it)
  SIEM01  user  soarbackfill  (no password, login only through the forced command)
          /usr/local/sbin/soar-backfill-replay.py   (root 0750)
          /usr/local/sbin/soar-backfill-forced.sh   (root 0755, authorized_keys forced command)
          /var/ossec/etc/shuffle_hook               (root 0600, the Shuffle webhook URL)
          /etc/sudoers.d/soar-backfill              (soarbackfill may run only the replay as root)
          ~soarbackfill/.ssh/authorized_keys        (SOAR01 public key, forced command, no pty)

The webhook URL is read from SHUFFLE_WEBHOOK_URL in ../.env and sent to SIEM01 over stdin only
(never on a command line). The private key is generated on SOAR01 and never copied off it.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from labssh import connect, env, run  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BF = os.path.join(REPO, "configs", "soar01", "backfill")
KEY = "/root/.ssh/soar_backfill_rsa"


def capture_sudo(c, pw: str, inner: str) -> str:
    """Run 'sudo bash -c <inner>' and return stdout, sending the password only if sudo needs one."""
    _, o0, _ = c.exec_command("sudo -n true")
    need = o0.channel.recv_exit_status() != 0
    cmd = ("sudo -k -S -p '' " if need else "sudo ") + "bash -c " + repr(inner)
    i, o, e = c.exec_command(cmd)
    if need:
        i.write(pw + "\n")
    i.flush()
    i.channel.shutdown_write()
    out = o.read().decode(errors="replace")
    err = e.read().decode(errors="replace")
    o.channel.recv_exit_status()
    return out + err


def soar_pubkey(c, pw) -> str:
    # generate the key on SOAR01 if absent, then print the public half
    inner = (f'umask 077; test -f {KEY} || '
             f'ssh-keygen -t rsa -b 3072 -N "" -C soar-backfill -f {KEY} >/dev/null 2>&1; '
             f'cat {KEY}.pub')
    out = capture_sudo(c, pw, inner)
    pub = next((l for l in out.splitlines() if l.startswith("ssh-")), "")
    if not pub:
        sys.exit("could not read the SOAR01 public key:\n" + out)
    return pub


INSTALL = r'''
set -eu
PUB=$(cat /tmp/soar-bf/soar_bf.pub)
read -r HOOK || true
[ -n "$HOOK" ] || { echo "no hook on stdin"; exit 1; }

id soarbackfill >/dev/null 2>&1 || useradd -r -m -d /var/lib/soarbackfill -s /bin/bash soarbackfill
install -m 0750 -o root -g root /tmp/soar-bf/soar-backfill-replay.py /usr/local/sbin/soar-backfill-replay.py
install -m 0755 -o root -g root /tmp/soar-bf/soar-backfill-forced.sh  /usr/local/sbin/soar-backfill-forced.sh

umask 077
printf '%s\n' "$HOOK" > /var/ossec/etc/shuffle_hook
chown root:root /var/ossec/etc/shuffle_hook
chmod 0600 /var/ossec/etc/shuffle_hook

cat > /etc/sudoers.d/soar-backfill <<'EOF'
soarbackfill ALL=(root) NOPASSWD: /usr/local/sbin/soar-backfill-replay.py *
EOF
chmod 0440 /etc/sudoers.d/soar-backfill
visudo -cf /etc/sudoers.d/soar-backfill

install -d -m 0700 -o soarbackfill -g soarbackfill /var/lib/soarbackfill/.ssh
AK=/var/lib/soarbackfill/.ssh/authorized_keys
OPTS='command="/usr/local/sbin/soar-backfill-forced.sh",no-port-forwarding,no-X11-forwarding,no-agent-forwarding,no-pty'
printf '%s %s\n' "$OPTS" "$PUB" > "$AK"
chown soarbackfill:soarbackfill "$AK"; chmod 0600 "$AK"

rm -rf /tmp/soar-bf
echo "SIEM01 backfill endpoint installed for user soarbackfill"
'''


def install(keys_env) -> int:
    hook = env().get("SHUFFLE_WEBHOOK_URL", "")
    if not hook:
        sys.exit("SHUFFLE_WEBHOOK_URL missing in ../.env (run setup-soar01-workflow.py first)")

    cs, pws = connect("soar01")
    pub = soar_pubkey(cs, pws)
    print("SOAR01 key ready:", pub.split()[-1])

    cm, pwm = connect("siem01")
    sftp = cm.open_sftp()
    run(cm, pwm, "rm -rf /tmp/soar-bf && mkdir -p /tmp/soar-bf")  # as login user; sftp writes here
    for name in ("soar-backfill-replay.py", "soar-backfill-forced.sh"):
        data = open(os.path.join(BF, name), "rb").read().replace(b"\r\n", b"\n")
        with sftp.open(f"/tmp/soar-bf/{name}", "wb") as f:
            f.write(data)
    with sftp.open("/tmp/soar-bf/soar_bf.pub", "w") as f:
        f.write(pub + "\n")
    with sftp.open("/tmp/soar-bf/install.sh", "wb") as f:
        f.write(INSTALL.encode())
    sftp.close()
    rc = run(cm, pwm, "sudo bash /tmp/soar-bf/install.sh", stdin_extra=(hook + "\n").encode())
    if rc:
        return rc

    # deploy the updated watchdog (carries the backfill call)
    import subprocess
    print("--- deploying the updated watchdog ---")
    return subprocess.call([sys.executable, os.path.join(REPO, "scripts", "setup-soar01-watchdog.py")])


def status() -> int:
    cm, pwm = connect("siem01")
    print("=== SIEM01 ===")
    run(cm, pwm, "sudo bash -c 'ls -l /usr/local/sbin/soar-backfill-* /etc/sudoers.d/soar-backfill "
        "/var/ossec/etc/shuffle_hook 2>&1; echo authorized_keys:; "
        "sed -E \"s/(ssh-ed25519 AAAA[A-Za-z0-9+/]{12}).*/\\1.../\" /var/lib/soarbackfill/.ssh/authorized_keys 2>&1; "
        "echo recent:; journalctl -t soar-backfill -n 8 --no-pager -o short-iso 2>&1'")
    cs, pws = connect("soar01")
    print("=== SOAR01 ===")
    run(cs, pws, f"sudo bash -c 'ls -l {KEY} 2>&1; echo last-ok:; "
        "( d=$(cat /var/lib/soar-watchdog/last-ok 2>/dev/null); "
        "[ -n \"$d\" ] && date -u -d @$d +%Y-%m-%dT%H:%M:%SZ || echo none )'")
    return 0


def test(since, until) -> int:
    cs, pws = connect("soar01")
    print(f"SOAR01 -> SIEM01 replay {since}..{until}")
    return run(cs, pws, f"sudo ssh -i {KEY} -o BatchMode=yes -o StrictHostKeyChecking=accept-new "
               f"soarbackfill@10.10.30.10 '{since} {until}'")


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    a = sys.argv[1:]
    if a and a[0] == "status":
        return status()
    if a and a[0] == "test":
        return test(a[1], a[2])
    return install(None)


if __name__ == "__main__":
    sys.exit(main())
