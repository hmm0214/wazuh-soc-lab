"""Build the WS01 unattended-install config ISO.

usage: python build-ws01-iso.py OUT.iso
Needs: pycdlib. Reads passwords from ../.env (WS01_LOCAL_ADMIN_PASSWORD,
DC_ADMIN_PASSWORD) and the VMware Tools installer from VMware Workstation's
windows.iso. The ISO contains secrets: keep it local.
"""
import io
import os
import sys

import pycdlib

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS_ISO = r"C:\Program Files\VMware\VMware Workstation\windows.iso"


def env() -> dict:
    out = {}
    for line in open(os.path.join(REPO, ".env"), encoding="utf-8"):
        if "=" in line and not line.startswith("#"):
            k, v = line.strip().split("=", 1)
            out[k] = v
    return out


def main(dst: str) -> None:
    e = env()
    cfg = os.path.join(REPO, "configs", "ws01")
    unattend = open(os.path.join(cfg, "autounattend.xml"), encoding="utf-8").read()
    unattend = unattend.replace("__LOCAL_ADMIN_PASSWORD__", e["WS01_LOCAL_ADMIN_PASSWORD"])
    stage1 = open(os.path.join(cfg, "stage1.ps1"), encoding="utf-8").read()
    stage1 = stage1.replace("__DOMAIN_ADMIN_PASSWORD__", e["DC_ADMIN_PASSWORD"].replace("'", "''"))
    assert "__" not in unattend.split("-->", 1)[1] and "__DOMAIN" not in stage1

    tools = pycdlib.PyCdlib()
    tools.open(TOOLS_ISO)
    buf = io.BytesIO()
    tools.get_file_from_iso_fp(buf, iso_path="/SETUP.EXE;1")
    tools.close()

    iso = pycdlib.PyCdlib()
    iso.new(joliet=3, vol_ident="SOCLAB_WS01")
    iso.add_directory("/SOCLAB", joliet_path="/soclab")
    files = [
        ("/AUTOUNAT.XML;1", "/autounattend.xml", unattend.encode("utf-8")),
        ("/SOCLAB/STAGE1.PS1;1", "/soclab/stage1.ps1", stage1.encode("utf-8-sig")),
        ("/SOCLAB/VMTOOLS.EXE;1", "/soclab/vmtools-setup.exe", buf.getvalue()),
    ]
    for iso_path, joliet_path, data in files:
        iso.add_fp(io.BytesIO(data), len(data), iso_path, joliet_path=joliet_path)
    iso.write(dst)
    iso.close()
    print("wrote", dst, os.path.getsize(dst), "bytes")


if __name__ == "__main__":
    main(sys.argv[1])
