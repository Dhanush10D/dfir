# Case 04: Browser download and outbound traffic

Same morning (2 Jan 2026). `alice` searches the web and downloads `payload.exe` from
`evil.example` in Chrome; `bob` downloads `tool.zip` in Firefox. The network capture shows the DNS
lookup, the HTTP download and a TLS connection to `c2.example`. A PowerShell history shows a
script fetched from the same domain.

| File | Kind | Parser | What it shows |
|---|---|---|---|
| `iocs.csv` | import as IOCs (first) | - | `evil.example`, `c2.example`, two IPs, the download URL |
| `History` | `file` | browser (Chrome) | visits, a search, the download |
| `places.sqlite` | `file` | browser (Firefox) | visits, the download |
| `capture.pcap` | `pcap` | pcap | DNS, HTTP GET, TLS ClientHello with SNI `c2.example` |
| `capture.pcapng` | `pcap` | pcap | the same HTTP request in pcapng format |
| `ConsoleHost_history.txt` | `log` | shell_history (PowerShell) | `Invoke-WebRequest` from `evil.example` |

18 events. **Expected alerts**: IOC matches for `evil.example`, `c2.example`, `203.0.113.10`,
`203.0.113.20` and the download URL.

**What to show**
* Timeline: `evil.example` (free text), then pivot on `dst_ip` from the event drawer.
* Entities & graph: domain -> IP -> host links.
* AI analyst: plain-language search "connections to c2.example".
* Response: *phishing* playbook; indicator enrichment (offline provider) on the IOCs.
* Reports: the **IOC report** (HTML / JSON / STIX 2.1 / CSV).
