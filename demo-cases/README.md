# dfirbench demo cases

Eight ready-to-load cases built from the sample evidence that ships with the project (the demo
case in `data/demo/` and the parser test samples in `backend/tests/fixtures/`). All data is
synthetic or public test data: documentation IP ranges (192.0.2.x, 198.51.100.x, 203.0.113.x),
`.example` domains, invented users. None of the files run anything.

| # | Folder | Story | Evidence types | Main features shown |
|---|---|---|---|---|
| 1 | `case-01-web-server-compromise` | SSH brute force, backdoor account, data upload | Linux auth log, shell history, pcap, script, IOCs | Linux rules, IOC matches, YARA, network events, risk score, ATT&CK |
| 2 | `case-02-windows-account-changes` | New local admin account, blocked RDP from the internet | 2 Windows Security event logs | EVTX parser, Windows account rules |
| 3 | `case-03-workstation-execution-artifacts` | Unknown program `evil.exe`: execution and persistence | Registry hives (SYSTEM, SOFTWARE, NTUSER.DAT), Amcache, Prefetch, LNK, IOCs | Registry/Amcache/Prefetch/LNK parsers, filename and hash IOCs |
| 4 | `case-04-browser-download-and-network` | Download from `evil.example`, then outbound traffic | Chrome + Firefox history, pcap + pcapng, PowerShell history, IOCs | Browser parser, DNS/HTTP/TLS events, domain/URL/IP IOCs |
| 5 | `case-05-linux-host-logins` | SSH logins on web01, new privileged user, gaps in the log | auth.log, journald JSON, wtmp, btmp, bash + zsh history, IOCs | Log-integrity (anti-forensics) rules, login records |
| 6 | `case-06-usb-stick-disk-image` | Seized USB stick with a deleted file | FAT disk image, SYSTEM hive, compressed (MAM) Prefetch, IOCs | Sleuth Kit file-system timeline, USB device history |
| 7 | `case-07-triage-bundle-integrity` | Collector bundles: one clean, two tampered | 3 triage bundle ZIPs | Bundle ingest, manifest hash checks, quarantine, rejection of unsafe archives |
| 8 | `case-08-web-firewall-csv-logs` | Web scanning, login attempts, firewall drops | Apache access log, IIS log, Windows Firewall log, SIEM CSV, EDR TSV, IOCs | Automatic type detection, web/W3C/CSV parsers, cross-source timeline |

AI analyst, response playbooks, notes/bookmarks, reports and chain of custody work on every
case; each case README says what to show there.

## Load the cases (recommended)

After cloning, start the stack and create the first administrator (see the
[Quickstart](../README.md#quickstart)). Then one command loads all eight cases. The loader uses the
API: it creates each case, imports its `iocs.csv` **first** (IOCs have no screen in the UI yet),
uploads every file, processes it, waits, and prints the alerts. It only needs Python 3.10+ (standard
library, no packages).

```bash
# from the repository root, with the stack running
DFIR_ADMIN_PASSWORD='<admin password>' python demo-cases/load_cases.py --admin-email admin@example.org
# only some cases:  ... load_cases.py --admin-email admin@example.org --only 1 3 7
```

PowerShell:

```powershell
$env:DFIR_ADMIN_PASSWORD='<admin password>'
python demo-cases\load_cases.py --admin-email admin@example.org
```

Loading takes a few minutes. Each run creates new cases (nothing is deleted), so run it once, then
log in and open the cases from the **Cases** page.

## Or load a case by hand (live upload in front of the audience)

1. **Cases** -> fill in **New case** -> **Create**.
2. If the folder has `iocs.csv`, import it first via the API docs
   (<http://127.0.0.1:8000/api/v1/docs>, `POST /cases/{case_id}/iocs/import`, body
   `{"format": "csv", "content": "<paste the file>"}`).
3. **Evidence & custody** -> **Choose File** -> **Upload** (the evidence type is detected
   automatically), then **Process** (**Ingest bundle** for ZIP bundles).

## Not covered by these files

* **Memory images (Volatility)**: no sample memory image is included; it needs a real capture.
* **Zeek**: optional engine, not in the worker image.
* **Cloud exports**: no parser yet.
* **PE static analysis** of executables: the repo's test executable is left out on purpose.
* Rules that need attack command lines (shadow-copy deletion, recovery disabled, encoded
  PowerShell, log clearing from the command line) have no sample here.
