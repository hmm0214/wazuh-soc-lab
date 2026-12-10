"""Upload configs/soar01/setup.sh and run it on SOAR01 over SSH to bring up the
SOAR stack (Shuffle + DFIR-IRIS).

usage: python setup-soar01.py
Reads SOAR01 credentials and the IRIS passwords from ../.env. The IRIS passwords are
exported into the remote shell on stdin, never written to a file on SOAR01. Safe to re-run.
"""
import os
import shlex
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from labssh import connect, env, run  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main() -> int:
    e = env()
    c, pw = connect("soar01")
    body = open(os.path.join(REPO, "configs", "soar01", "setup.sh"), "rb").read().replace(b"\r\n", b"\n")
    head = (
        f"export IRIS_DB_PASSWORD={shlex.quote(e['IRIS_DB_PASSWORD'])}\n"
        f"export IRIS_ADMIN_PASSWORD={shlex.quote(e['IRIS_ADMIN_PASSWORD'])}\n"
    ).encode()
    return run(c, pw, "sudo bash -s", head + body)


if __name__ == "__main__":
    sys.exit(main())
