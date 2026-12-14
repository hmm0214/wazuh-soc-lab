"""Run a PowerShell script on WS01 through VMware Tools guest operations (WS01 local admin).

usage: python labguest.py ws01 -f FILE.ps1 [--put LOCAL GUEST ...]
       python labguest.py ws01 "powershell code"

For when DC01 is suspended: WinRM with a domain account needs the DC, and WinRM with a local
account is refused (UAC remote restrictions). Prints the last lines of the script output.
"""
import importlib.util
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location("svr", os.path.join(HERE, "setup-velociraptor.py"))
svr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(svr)


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    args = sys.argv[1:]
    if len(args) < 2 or args[0].lower() not in svr.VMX:
        print(__doc__)
        return 2
    host, rest = args[0].lower(), args[1:]
    files = []
    while "--put" in rest:
        i = rest.index("--put")
        files.append((rest[i + 1], rest[i + 2]))
        del rest[i:i + 3]
    code = open(rest[1], encoding="utf-8-sig").read() if rest[0] == "-f" else rest[0]
    code += "\n'SOCLAB-GUEST-DONE'\n"
    return svr.run_guest_ps(host, code, files, "SOCLAB-GUEST-DONE")


if __name__ == "__main__":
    sys.exit(main())
