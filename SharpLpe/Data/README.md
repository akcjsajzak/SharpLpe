# CVE table

`cves.json` is the embedded source of truth for the scanner's missing-patch check
(category `cves`).

## Schema

Each entry maps a CVE to the KB(s) that fix it and the OS families it affects:

```json
{
  "cve": "CVE-2021-34527",
  "title": "PrintNightmare",
  "kbs": ["5004945", "5004948"],
  "os": ["win10", "srv2016", "srv2019"],
  "severity": "High",
  "technique": "Print Spooler LPE/RCE",
  "mitre": "T1068"
}
```

- `kbs` — numeric KB ids (no `KB` prefix). The scanner flags a CVE when the OS is
  affected and **none** of these KBs is installed.
- `os` — from the fixed vocabulary `win7`, `win8`, `win10`, `win11`, `srv2008`,
  `srv2012`, `srv2016`, `srv2019`, `srv2022`.
- `severity` — `High` | `Medium` | `Low`.

## Maintenance

```bash
python3 tools/gen_cves.py validate                 # check schema
python3 tools/gen_cves.py merge research.json      # merge new entries (dedup by CVE)
python3 tools/gen_cves.py from-csv additions.csv   # ingest a CSV (kbs/os are ';'-lists)
```

The ~100-entry target is grown incrementally from high-trust sources (MSRC Security
Update Guide, NVD, CISA KEV, vendor writeups). Accuracy of KB numbers and affected
OS families is prioritized over entry count — a wrong KB produces false
positives/negatives.

Note: a freshly installed Windows image only shows CVEs whose fix KBs postdate the
media's build date. The LTSC 2021 test VM (media dated Oct 2021) therefore only
flags CVEs fixed by late-2021-and-later updates.
