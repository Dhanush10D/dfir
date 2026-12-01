# Case 07: Collector bundles and integrity checks

ZIP bundles in the format the dfirbench collectors produce (a `manifest.json` with the SHA-256
of every collected file). Upload all three as kind `triage_bundle` and press **Ingest bundle**.

| File | What happens |
|---|---|
| `good.zip` | Accepted. Each member (`auth.log`, `Security.evtx`, `processes.json`) becomes its own evidence item linked to the bundle and is processed. |
| `mismatch.zip` | Partially accepted. `auth.log` is ingested; `Security.evtx` (wrong hash in the manifest), `files/unlisted.txt` (not in the manifest) and `missing.log` (listed but absent) are **flagged and quarantined**; a notification is raised. The bundle itself still verifies. |
| `traversal_dotdot.zip` | **Rejected** (`unsafe_name`): it contains a member whose path tries to leave the extraction folder. Nothing is extracted. |

**Expected alerts** (from the members of `good.zip`): user created / privileged group from the
Windows log, SSH and account rules from the Linux auth log.

**What to show**
* Evidence & custody: the bundle summary (collector, host, member verdicts) and the derived items.
* The job list: `good` succeeded, `mismatch` partial, `traversal` failed with the reason.
* Custody chain of `mismatch.zip`: the `processed` entry with the 3 flagged members.
* Point made: tampered or hostile evidence is caught and recorded, never silently trusted.
