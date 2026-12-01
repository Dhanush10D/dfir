# Case 01: Web server compromise

The project's main demo story (full walkthrough: `data/demo/README.md` in the repo).
On 14 Sep 2026 an attacker at `203.0.113.45` brute-forces SSH on `web01`, logs in as `deploy`,
becomes root, creates the backdoor account `backupsvc` in `sudo`, downloads a script, adds a cron
job and uploads application secrets to `files.exfil-drop.example` (`198.51.100.23`).

| File | Kind | Parser | What it shows |
|---|---|---|---|
| `iocs.csv` | import as IOCs (first) | - | attacker/exfil IPs, both domains, script SHA-256 |
| `auth.log` | `log` | linux_auth | 24 failed logins, the successful one, sudo, new user, root login |
| `.bash_history` | `log` | shell_history | the attacker's commands with times |
| `capture.pcap` | `pcap` | pcap | DNS, HTTP download, TLS upload (SNI), cron call-backs |
| `dropper.sh` | `file` | yara_scan (explicit; the loader does this) | YARA hit `PowerShell_Encoded_Download`; paste into the AI script explainer |

**Expected alerts** (checked by running the rules on these files): SSH brute force, SSH success
after failures, Root login over SSH, New Linux user created, User added to a privileged group,
IOC matches (IPs, both domains), Log ends long before acquisition, plus the YARA match.

**What to show**
* Overview: risk score near 100 (high alerts on one host + several ATT&CK tactics).
* Timeline: `ip:203.0.113.45`, then the facets (event code, user).
* Alerts: open *SSH success after failures*, look at linked events, triage it.
* ATT&CK, Entities & graph: `203.0.113.45` -> `deploy` -> `web01`.
* AI analyst: "What did the attacker do after logging in?", Attack narrative, Explain a script
  (paste `dropper.sh`).
* Response: run the *credential compromise* or *data exfiltration* playbook.
* Reports: technical report -> submit -> approve (second user) -> sign -> verify.
