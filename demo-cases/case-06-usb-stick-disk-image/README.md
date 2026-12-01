# Case 06: USB stick review

A small FAT12 image of a seized USB stick: `README.TXT` and a **deleted** `EVIL.EXE` whose
directory entry is still there. The workstation's `SYSTEM` hive shows the SanDisk USB device being
connected, and a Windows 10 compressed (MAM) Prefetch file shows `EVIL.EXE` was run.

| File | Kind | Parser | What it shows |
|---|---|---|---|
| `iocs.csv` | import as IOCs (first) | - | file name `evil.exe` |
| `fat12.img` | `disk_image` | tsk_fs (Sleuth Kit, inside the worker) | file-system (MACB) timeline incl. the deleted file |
| `SYSTEM` | `file` | registry_hive | USB device first install / last arrival, the `EvilSvc` service |
| `EVIL.EXE-MAM.pf` | `file` | prefetch (LZXPRESS-compressed) | 2 run times |

**Expected alerts**: IOC match `filename evil.exe` (registry and prefetch events).

**What to show**
* Evidence & custody: the image's SHA-256/MD5 computed during upload; **Verify** re-hashes the
  stored original.
* Timeline: `source_type:filesystem` for the file-system timeline; the deleted entry.
* Timeline: `source_type:registry` for the USB device times next to the Prefetch run times.
* Reports: the **custody report** (evidence inventory with hashes).
