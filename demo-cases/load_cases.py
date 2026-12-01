"""Load the demo cases in this folder into a running dfirbench stack.

    python load_cases.py --admin-email admin@example.org                # all cases
    python load_cases.py --admin-email admin@example.org --only 1 4     # cases 1 and 4

The admin password is read from the DFIR_ADMIN_PASSWORD environment variable (or --admin-password).
For every case it: creates the case, imports iocs.csv first (so detection already knows the
indicators), uploads each file exactly like the UI does, starts processing, waits for the jobs to
finish, and prints the jobs and alerts. Each run creates new cases; nothing is changed or deleted.
Only the Python standard library is used.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
YARA = {"parsers": ["yara_scan"]}

# folder -> (title, severity, description, [(file, kind, process body)])
CASES: dict[int, tuple[str, str, str, str, list[tuple[str, str, dict[str, Any]]]]] = {
    1: (
        "case-01-web-server-compromise",
        "Demo 01: Web server compromise",
        "high",
        "SSH brute force on web01, backdoor account in sudo, data upload to an external host.",
        [
            ("auth.log", "log", {}),
            (".bash_history", "log", {}),
            ("capture.pcap", "pcap", {}),
            ("dropper.sh", "file", YARA),
        ],
    ),
    2: (
        "case-02-windows-account-changes",
        "Demo 02: Windows account changes",
        "medium",
        "New local account added to Administrators; blocked RDP attempts from the internet.",
        [
            ("new_user_security.evtx", "evtx", {}),
            ("security_short_selected.evtx", "evtx", {}),
        ],
    ),
    3: (
        "case-03-workstation-execution-artifacts",
        "Demo 03: Unknown program on a workstation",
        "high",
        "evil.exe in C:\\Users\\Public: registry, Amcache, Prefetch and shortcut evidence of execution and persistence.",
        [
            ("SYSTEM", "file", {}),
            ("SOFTWARE", "file", {}),
            ("NTUSER.DAT", "file", {}),
            ("Amcache.hve", "file", {}),
            ("EVIL.EXE-1A2B3C4D.pf", "file", {}),
            ("XPTOOL.EXE-0BADF00D.pf", "file", {}),
            ("evil.lnk", "file", {}),
        ],
    ),
    4: (
        "case-04-browser-download-and-network",
        "Demo 04: Browser download and outbound traffic",
        "medium",
        "A file downloaded from evil.example, followed by DNS, HTTP and TLS traffic to the same infrastructure.",
        [
            ("History", "file", {}),
            ("places.sqlite", "file", {}),
            ("capture.pcap", "pcap", {}),
            ("capture.pcapng", "pcap", {}),
            ("ConsoleHost_history.txt", "log", {}),
        ],
    ),
    5: (
        "case-05-linux-host-logins",
        "Demo 05: Linux logins and log integrity",
        "medium",
        "SSH activity on web01 from several sources, a new privileged account, and gaps in the logs.",
        [
            ("auth.log", "log", {}),
            ("journal.json", "log", {}),
            ("wtmp", "log", {}),
            ("btmp", "log", {}),
            (".bash_history", "log", {}),
            (".zsh_history", "log", {}),
        ],
    ),
    6: (
        "case-06-usb-stick-disk-image",
        "Demo 06: USB stick review",
        "low",
        "Image of a seized USB stick (with a deleted file) and the SYSTEM hive showing the device.",
        [
            ("fat12.img", "disk_image", {}),
            ("SYSTEM", "file", {}),
            ("EVIL.EXE-MAM.pf", "file", {}),
        ],
    ),
    7: (
        "case-07-triage-bundle-integrity",
        "Demo 07: Collector bundles and integrity checks",
        "low",
        "One clean triage bundle, one whose manifest does not match, and one with an unsafe path.",
        [
            ("good.zip", "triage_bundle", {}),
            ("mismatch.zip", "triage_bundle", {}),
            ("traversal_dotdot.zip", "triage_bundle", {}),
        ],
    ),
    8: (
        "case-08-web-firewall-csv-logs",
        "Demo 08: Web, firewall and CSV logs",
        "medium",
        "Scanning and login attempts in Apache, IIS and Windows Firewall logs, plus SIEM/EDR CSV exports.",
        [
            ("access.log", "log", {}),
            ("u_ex260914.log", "log", {}),
            ("pfirewall.log", "log", {}),
            ("siem_export.csv", "log", {}),
            ("edr_netconn.tsv", "log", {}),
        ],
    ),
}


class Api:
    def __init__(self, base: str) -> None:
        self.base = base.rstrip("/") + "/api/v1"
        self.token: str | None = None

    def call(self, method: str, path: str, body: Any = None, raw: bytes | None = None) -> tuple[int, Any]:
        headers = {"Accept": "application/json"}
        data: bytes | None = None
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        if raw is not None:
            data, headers["Content-Type"] = raw, "application/octet-stream"
        elif body is not None:
            data, headers["Content-Type"] = json.dumps(body).encode(), "application/json"
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=300) as resp:
                content, status = resp.read(), resp.status
        except urllib.error.HTTPError as exc:
            content, status = exc.read(), exc.code
        try:
            return status, json.loads(content) if content else None
        except ValueError:
            return status, None


def need(cond: bool, message: str, detail: Any = None) -> None:
    if not cond:
        print(f"FAIL: {message}\n{json.dumps(detail, indent=2, default=str)[:2000]}", file=sys.stderr)
        raise SystemExit(1)


def settle(api: Api, cid: str, timeout: float = 900) -> list[dict[str, Any]]:
    """Wait until no job is queued or running for a few polls in a row."""
    deadline, quiet = time.monotonic() + timeout, 0
    while time.monotonic() < deadline:
        status, body = api.call("GET", f"/cases/{cid}/jobs?limit=500")
        need(status == 200, "list jobs", body)
        items = list(body["items"])
        busy = any(j["status"] in ("queued", "running") for j in items)
        quiet = 0 if busy or not items else quiet + 1
        if quiet >= 3:
            return items
        time.sleep(3)
    need(False, f"jobs did not finish within {timeout}s")
    return []


def load(api: Api, number: int) -> None:
    folder, title, _severity, description, files = CASES[number]
    base = HERE / folder
    print(f"\n=== {title}")
    # No severity: dfirbench rates the case itself after the evidence is analysed.
    status, case = api.call("POST", "/cases", {"title": title, "description": description})
    need(status == 201, "create case", case)
    cid = case["id"]
    iocs = base / "iocs.csv"
    if iocs.is_file():
        status, body = api.call(
            "POST", f"/cases/{cid}/iocs/import", {"format": "csv", "content": iocs.read_text(encoding="utf-8")}
        )
        need(status == 200, "import iocs.csv", body)
        print(f"  IOCs imported: {body.get('created', 0)} created, {body.get('updated', 0)} updated")
    for name, kind, process in files:
        data = (base / name).read_bytes()
        status, body = api.call(
            "POST", f"/cases/{cid}/evidence", {"kind": kind, "original_name": name, "size_bytes": len(data)}
        )
        need(status == 201, f"create evidence {name}", body)
        eid = body["evidence"]["id"]
        status, body = api.call("PUT", f"/evidence/{eid}/upload", raw=data)
        need(status == 200, f"upload {name}", body)
        status, body = api.call("POST", f"/evidence/{eid}/finalize")
        need(status == 200 and body.get("ok"), f"finalize {name}", body)
        status, body = api.call("POST", f"/evidence/{eid}/process", process)
        need(status == 202, f"start processing {name}", body)
        print(f"  uploaded {name} ({kind})")
    jobs = settle(api, cid)
    counts: dict[str, int] = {}
    for job in jobs:
        key = f"{job['kind']}:{job['status']}"
        counts[key] = counts.get(key, 0) + 1
    print("  jobs: " + ", ".join(f"{k} x{v}" for k, v in sorted(counts.items())))
    status, body = api.call("GET", f"/cases/{cid}/alerts?limit=500")
    need(status == 200, "list alerts", body)
    for alert in sorted(body["items"], key=lambda a: (a["rule_id"], a["title"])):
        print(f"  alert {alert['rule_id']} [{alert['severity']}] {alert['title']}")
    if not body["items"]:
        print("  (no alerts)")
    status, detail = api.call("GET", f"/cases/{cid}")
    need(status == 200, "read case", detail)
    print(f"  severity (set automatically): {detail['severity']}")
    status, recs = api.call("GET", f"/cases/{cid}/playbook-recommendations")
    if status == 200:
        names = [f"{r['playbook']['id']} ({r['alert_count']} alerts)" for r in recs["items"]]
        print("  recommended playbooks: " + (", ".join(names) or "none"))
    print(f"  open {case['case_number']} from the Cases list at http://127.0.0.1:8080")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--base", default="http://127.0.0.1:8000")
    parser.add_argument("--admin-email", required=True)
    parser.add_argument("--admin-password", default=os.environ.get("DFIR_ADMIN_PASSWORD"))
    parser.add_argument("--only", type=int, nargs="*", help="case numbers to load (default: all)")
    args = parser.parse_args()
    need(bool(args.admin_password), "set DFIR_ADMIN_PASSWORD or pass --admin-password")
    api = Api(args.base)
    status, body = api.call("POST", "/auth/login", {"email": args.admin_email, "password": args.admin_password})
    need(status == 200 and body and body.get("tokens"), "login", body)
    api.token = body["tokens"]["access_token"]
    for number in args.only or sorted(CASES):
        need(number in CASES, f"unknown case {number} (choose from {sorted(CASES)})")
        load(api, number)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
