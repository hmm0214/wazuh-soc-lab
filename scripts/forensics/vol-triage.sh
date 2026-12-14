#!/usr/bin/env bash
# Windows memory triage with Volatility 3 (KALI01, /opt/volatility3).
# usage: vol-triage.sh IMAGE.vmem [MARKER]
#   Runs the standard triage plugins and writes text + JSON per plugin to <image dir>/vol/.
#   A VMware .vmem needs its .vmss next to it (Volatility stacks the VMware layer from it).
#   MARKER: optional string to search in process memory (windows.vadyarascan). Searched as ASCII and
#   UTF-16 ("wide"): .NET and PowerShell keep strings as UTF-16, --yara-string alone finds only ASCII.
set -u
IMG=$1
MARKER=${2:-}
OUT=$(dirname "$IMG")/vol
VOL="/opt/volatility3/bin/vol -q -f $IMG"
mkdir -p "$OUT"

run() {  # run NAME PLUGIN [ARGS...]
  local name=$1; shift
  local t0=$SECONDS
  $VOL -r json "$@" > "$OUT/$name.json" 2> "$OUT/$name.err"
  $VOL "$@" > "$OUT/$name.txt" 2>> "$OUT/$name.err"
  echo "$name: $(( SECONDS - t0 ))s, $(wc -l < "$OUT/$name.txt") lines"
}

run pslist   windows.pslist
run pstree   windows.pstree
run psscan   windows.psscan
run cmdline  windows.cmdline
run netscan  windows.netscan    # pool scan: returned nothing on Windows 11 24H2 (build 26100)
run netstat  windows.netstat    # walks tcpip.sys structures: works on 26100
run malfind  windows.malfind
run svcscan  windows.svcscan
run filescan windows.filescan
if [ -n "$MARKER" ]; then
  printf 'rule marker { strings: $s = "%s" ascii wide nocase condition: $s }\n' "$MARKER" > "$OUT/marker.yar"
  run yara-marker windows.vadyarascan --yara-file "$OUT/marker.yar"
fi
( cd "$(dirname "$IMG")" && sha256sum ./*.vmem ./*.vmss > "$OUT/SHA256SUMS.after" )
echo "done: $OUT"
