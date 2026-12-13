# Web attack on WEB01 (OWASP Juice Shop) — 2026-12-13

Target: `http://10.10.20.10` (nginx on WEB01, DMZ, in front of OWASP Juice Shop which listens on
`127.0.0.1:3000`). Source: KALI01 (10.10.40.10). Script:
[scripts/attack-scenarios/13-web01-juiceshop.sh](../scripts/attack-scenarios/13-web01-juiceshop.sh).
Wazuh reads nginx `access.log` on WEB01 (agent 003).

## What was run

| # | Technique | Request | Result |
|---|---|---|---|
| 1 | SQLi authentication bypass | `POST /rest/user/login`, body `{"email":"' OR 1=1--","password":"x"}` | **Succeeded** — logged in as `admin@juice-sh.op`, got an auth token |
| 2 | UNION-based SQLi (data exfiltration) | `GET /rest/products/search?q=qwert'))UNION SELECT id,email,password,NULL... FROM Users--` | **Succeeded** — dumped 24 user accounts (email + MD5 password hash; admin hash = MD5("admin123")) |
| 3 | Boolean probe | `GET /rest/products/search?q=' OR '1'='1` | 200 |

The product-search SELECT has 10 columns (found by the "same number of result columns" error at
other counts); email maps to the product name field, password hash to the description field.

## What Wazuh detected (before tuning)

| Attack | Stock alert | Level | Reaches SOAR (≥10)? |
|---|---|---|---|
| Login bypass (POST body) | — none — | — | no — **blind spot** |
| UNION credential dump (GET) | 31103 → 31106 "web attack returned 200" | **6** | no |
| `' OR '1'='1` (GET) | 31164 "SQL injection attempt" | 6 | no |

Two gaps:
1. **The successful credential dump was only level 6.** Stock 31103 flags a SQLi *attempt* at
   level 7, but 31106 *downgrades* it to level 6 once the response is 200 — i.e. the more the
   injection actually works, the quieter the alert. A UNION that returns 200 is exfiltration, not a
   probe, and at level 6 it never becomes a SOAR case or reaches an analyst.
2. **The login bypass produced no alert at all.** Its payload is in the JSON request body;
   nginx `access.log` records only the request line (method + URL), so no access-log rule can see
   a body-based injection.

## Tuning ([configs/wazuh/manager/rules/soclab-web.xml](../configs/wazuh/manager/rules/soclab-web.xml))

| Rule | Level | Fires on |
|---|---|---|
| 100540 | 10 | `UNION … SELECT` in the URL (child of 31103/31106/31164) — UNION-based SQLi, reaches SOAR |
| 100541 | 12 | the UNION also reads a credential table (`FROM … user/cred/account/login/password…`) — data exfiltration |

After tuning, the same attack raises **100541 L12** for the credential dump (source attributed to
10.10.40.10) and the probe stays 31164 L6. Verified live (re-ran the scenario → 100541 L12 in the
indexer) and with `wazuh-logtest` on the exact access-log lines:

- `UNION SELECT … FROM Users` → 100541 L12
- `UNION SELECT … FROM Products` (no credential table) → 100540 L10
- `' OR '1'='1` → 31164 L6 (correctly not 100540 — no UNION)
- `apple juice` → 31100 only (no SQLi rule)

## Limits / still open

- The POST-body login bypass stays a blind spot for an access-log-only pipeline. Options not taken
  here: forward the Juice Shop application log, or put a WAF (e.g. ModSecurity) in front that logs
  the body. Recorded as a known gap.
- Juice Shop returns 200 for every path, so the stock "many 400/404" scanner rules do not fire
  (noted earlier in [lab-journal](../docs/lab-journal.md)); unchanged.
