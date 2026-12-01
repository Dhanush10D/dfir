# Case 03: Unknown program on a workstation

User `alice`'s Windows PC, 2 Jan 2026. An unknown program `C:\Users\Public\evil.exe` shows up in
almost every Windows artefact: it ran (Prefetch, UserAssist, BAM, ShimCache, Amcache), it was set
to start again (a Run key, Winlogon `Userinit`, a service `EvilSvc`), a shortcut points to it, and a
"sticky keys" debugger entry was added. A SanDisk USB stick was also connected.

| File | Kind | Parser | What it shows |
|---|---|---|---|
| `iocs.csv` | import as IOCs (first) | - | `evil.exe`, its Amcache SHA-1, remote IP `203.0.113.50` |
| `SYSTEM` | `file` | registry_hive | services (`EvilSvc`), USB device, ShimCache, BAM |
| `SOFTWARE` | `file` | registry_hive | Run key, Winlogon Userinit, IFEO debugger on `sethc.exe`, installed programs |
| `NTUSER.DAT` | `file` | registry_hive | user Run key, UserAssist (run count), RunMRU, typed paths/URLs |
| `Amcache.hve` | `file` | amcache | file entry with SHA-1, program, driver |
| `EVIL.EXE-1A2B3C4D.pf` | `file` | prefetch | 2 run times |
| `XPTOOL.EXE-0BADF00D.pf` | `file` | prefetch | an older (Windows XP format) prefetch file |
| `evil.lnk` | `file` | lnk | shortcut target times and arguments |

33 events. **Expected alerts**: IOC match `filename evil.exe` (several events), IOC match on the
SHA-1.

**What to show**
* Timeline: `file_path:*evil.exe*` lines up Prefetch, Amcache, UserAssist, BAM, ShimCache and
  LNK on one timeline: the "evidence of execution" story.
* Facets by `source_type` (registry, amcache, prefetch, lnk).
* AI analyst: "Is there evidence that evil.exe was executed, and how does it persist?"
* Response: *malware* playbook. Notes & bookmarks: bookmark the Run key and the IFEO entry.
