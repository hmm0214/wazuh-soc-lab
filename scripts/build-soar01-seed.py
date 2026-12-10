"""Build the cloud-init NoCloud seed ISO (label CIDATA) for the SOAR01 autoinstall.

usage: python build-soar01-seed.py OUT.iso
Needs pycdlib and openssl (Git Bash ships it) to hash SOAR01_PASSWORD from ../.env.
Attach OUT.iso as a second CD on the SOAR01 VM; the Ubuntu 24.04 installer picks it up.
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
    pw = env()["SOAR01_PASSWORD"]
    h = subprocess.run(["openssl", "passwd", "-6", "-stdin"], input=pw, capture_output=True, text=True, check=True).stdout.strip()
    assert h.startswith("$6$")
    ud = open(os.path.join(REPO, "configs", "soar01", "user-data"), encoding="utf-8").read().replace("__PASSWORD_HASH__", h)
    files = {"user-data": ud.encode(), "meta-data": b"instance-id: soar01\nlocal-hostname: soar01\n"}
    iso = pycdlib.PyCdlib()
    iso.new(interchange_level=3, joliet=3, rock_ridge="1.09", vol_ident="cidata")
    for name, data in files.items():
        iso.add_fp(io.BytesIO(data), len(data), "/" + name.upper().replace("-", "_") + ".;1",
                   rr_name=name, joliet_path="/" + name)
    iso.write(dst)
    iso.close()
    print("wrote", dst)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
