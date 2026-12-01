# Case 08: Web, firewall and CSV logs

The three log families added for real-world investigations. Upload them without choosing a type:
dfirbench detects each one and starts processing. On 14 Sep 2026 `203.0.113.45` scans the web
server, guesses a login, hits the Exchange/IIS front end, is dropped by the workstation firewall,
and shows up in a SIEM export of Windows logons.

| File | Detected as | Parser | What it shows |
|---|---|---|---|
| `iocs.csv` | import as IOCs (first) | - | `203.0.113.45`, `198.51.100.23` |
| `access.log` | Web server access log (Apache/Nginx) | web_access | normal browsing, then `/admin/`, `/wp-login.php`, `/.env` probes (404/403), a failed then successful `POST /login`, a TLS handshake sent to the HTTP port (400) |
| `u_ex260914.log` | W3C extended log (IIS) | w3c | OWA logon by `alice`, probes of `/aspnet_client/` and `/ecp/` from the attacker |
| `pfirewall.log` | W3C extended log (Windows Firewall) | w3c | RDP (3389) and SMB (445) attempts **dropped**, ICMP ping dropped, outbound HTTPS allowed |
| `siem_export.csv` | CSV export with a timestamp column | csv_events | failed and successful logons, special privileges, a new account (columns `TimeCreated`, `Computer`, `EventID`, `TargetUserName`, `IpAddress`) |
| `edr_netconn.tsv` | CSV export with a timestamp column (tab-separated) | csv_events | outbound connections to `198.51.100.23` |

Each file also contains one or two deliberately broken lines; the parse-run manifest counts them
as errors (records read = events + skipped + errors), which shows that nothing is dropped silently.

**Expected alerts**: IOC matches for `203.0.113.45` (web, IIS, firewall and CSV events) and
`198.51.100.23`.

**What to show**
* Evidence & custody: pick each file and point at the "Detected: ..." line; no file type to choose.
* Timeline: `ip:203.0.113.45` puts web requests, IIS requests, firewall drops and logons from four
  different sources on one timeline. Facet by `source_type` (`web_access`, `iis`, `firewall`, `csv`).
* Timeline: `event_code:404 OR event_code:403` for the scanning; `event_code:fw_drop` for blocked
  connections.
* AI analyst: "What did 203.0.113.45 try against our web servers?"
