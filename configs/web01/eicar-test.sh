#!/bin/bash
# Phase 3 step 6: serve the EICAR test file from WEB01 for one test, then take it down.
#   python scripts/labssh.py web01 -f configs/web01/eicar-test.sh          (on)
#   then on WS01:  Invoke-WebRequest http://10.10.20.10/eicar-test/eicar.com -OutFile C:\Users\Public\Downloads\eicar.com
#   edit MODE=off below (or run the "off" block by hand) to remove it.
# The EICAR string is assembled from two halves so the full string never sits in the repo
# (Defender on the laptop would quarantine this file).
set -e
MODE=${MODE:-on}
SITE=/etc/nginx/sites-enabled/juiceshop
if [ "$MODE" = on ]; then
  mkdir -p /var/www/eicar
  A='X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR'
  B='-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
  printf '%s%s' "$A" "$B" > /var/www/eicar/eicar.com
  printf '%s\n' '# EICAR test only. Remove after the test.' \
    'location /eicar-test/ { alias /var/www/eicar/; default_type application/octet-stream; }' > /etc/nginx/snippets/eicar-test.conf
  grep -q eicar-test "$SITE" || sed -i '0,/    location \//s//    include snippets\/eicar-test.conf;\n    location \//' "$SITE"
else
  sed -i '/include snippets\/eicar-test.conf;/d' "$SITE"
  rm -rf /var/www/eicar /etc/nginx/snippets/eicar-test.conf
fi
nginx -t 2>&1 | tail -1
systemctl reload nginx
sleep 1
echo "eicar bytes served: $(curl -s -m 5 http://127.0.0.1/eicar-test/eicar.com | head -c 200 | wc -c)  (68 = on; Juice Shop page = off)"
