# Case 05: Linux logins and log integrity

`web01`, 31 Dec 2025 - 2 Jan 2026. SSH logins from several sources, a failed login from
`203.0.113.66`, a new account `backdoor` added to a privileged group, and a script downloaded from
`203.0.113.9`. The auth log also has **out-of-order timestamps** and a **long gap**, which is what
the anti-forensics rules look for.

| File | Kind | Parser | What it shows |
|---|---|---|---|
| `iocs.csv` | import as IOCs (first) | - | `203.0.113.50`, `203.0.113.66`, `203.0.113.9` |
| `auth.log` | `log` | linux_auth | SSH accepted/failed, sudo, user and group changes |
| `journal.json` | `log` | journal_json | journald export: SSH login, USB kernel message |
| `wtmp` | `log` | wtmp | boot, login, logout, shutdown |
| `btmp` | `log` | wtmp | a failed login |
| `.bash_history` | `log` | shell_history | `wget` of a script (one line has no time: dated at upload) |
| `.zsh_history` | `log` | shell_history | `curl` to `evil.example` |

33 events. **Expected alerts**: Timestamps out of order within a log, Logging gap within a
source, Log ends long before acquisition, New Linux user created, User added to a privileged
group, IOC matches (`203.0.113.50`, `203.0.113.66`).

**What to show**
* Alerts: the three log-integrity alerts and what they mean for trusting the evidence.
* Evidence & custody: the parse-run manifest (records read vs. events, warnings).
* AI analyst: Attack narrative; note the gaps it reports.
* Response: *log tampering* playbook.
