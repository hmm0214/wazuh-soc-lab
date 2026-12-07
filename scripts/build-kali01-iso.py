"""Build the small KALISETUP ISO that carries configs/kali01/setup.sh into KALI01.

usage: python build-kali01-iso.py OUT.iso
The password hash for user kali is made from KALI01_PASSWORD in ../.env (openssl passwd -6),
so the ISO holds a hash, never the plain password. Keep the ISO out of the repo.
"""
import io
import os
import subprocess
import sys

import pycdlib

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def env() -> dict:
    out = {}
    for line in open(os.path.join(REPO, ".env"), encoding="utf-8"):
        if "=" in line and not line.startswith("#"):
            k, v = line.strip().split("=", 1)
            out[k] = v
    return out


def main(dst: str) -> None:
    pw = env()["KALI01_PASSWORD"]
    h = subprocess.run(["openssl", "passwd", "-6", "-stdin"], input=pw, capture_output=True,
                       text=True, check=True).stdout.strip()
    assert h.startswith("$6$")
    script = open(os.path.join(REPO, "configs", "kali01", "setup.sh"), "rb").read().replace(b"\r\n", b"\n")
    script = script.replace(b"__PASSWORD_HASH__", h.encode())
    iso = pycdlib.PyCdlib()
    iso.new(interchange_level=3, joliet=3, rock_ridge="1.09", vol_ident="KALISETUP")
    iso.add_fp(io.BytesIO(script), len(script), "/SETUP.SH;1", rr_name="setup.sh", joliet_path="/setup.sh")
    iso.write(dst)
    iso.close()
    print("wrote", dst)


if __name__ == "__main__":
    main(sys.argv[1])
