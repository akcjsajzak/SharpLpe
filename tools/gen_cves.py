#!/usr/bin/env python3
"""Maintain SharpLpe's embedded CVE table (Data/cves.json).

Commands:
  validate                 check schema of Data/cves.json
  merge <extra.json>       merge entries (dedup by CVE, prefer incoming data)
  from-csv <file.csv>      rebuild from a CSV (cols: cve,title,kbs,os,severity,technique,mitre;
                           kbs and os are ';'-separated lists)
"""
import csv
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "..", "SharpLpe", "Data", "cves.json")
OS_VOCAB = {"win7", "win8", "win10", "win11", "srv2008", "srv2012", "srv2016", "srv2019", "srv2022"}
SEV_VOCAB = {"High", "Medium", "Low"}
REQUIRED = ["cve", "title", "kbs", "os", "severity", "technique", "mitre"]


def validate(entries):
    errs = []
    seen = set()
    for i, e in enumerate(entries):
        for k in REQUIRED:
            if k not in e:
                errs.append(f"entry {i} ({e.get('cve', '?')}): missing '{k}'")
        cve = e.get("cve")
        if cve in seen:
            errs.append(f"entry {i}: duplicate {cve}")
        seen.add(cve)
        if "kbs" in e and (not isinstance(e["kbs"], list) or not all(isinstance(x, str) and x.isdigit() for x in e["kbs"])):
            errs.append(f"entry {i} ({cve}): kbs must be list of digit strings")
        if "os" in e and (not isinstance(e["os"], list) or not all(x in OS_VOCAB for x in e["os"])):
            errs.append(f"entry {i} ({cve}): os has invalid value")
        if "severity" in e and e["severity"] not in SEV_VOCAB:
            errs.append(f"entry {i} ({cve}): severity {e['severity']}")
    return errs


def load(path):
    with open(path) as f:
        return json.load(f)


def save(entries, path):
    entries.sort(key=lambda e: e.get("cve", ""))
    with open(path, "w") as f:
        json.dump(entries, f, indent=2, ensure_ascii=False)
        f.write("\n")


def cmd_validate():
    entries = load(DATA)
    errs = validate(entries)
    if errs:
        print("INVALID:")
        for e in errs:
            print("  " + e)
        sys.exit(1)
    print(f"OK: {len(entries)} entries valid")


def cmd_merge(path):
    base = load(DATA)
    extra = load(path)
    by = {e["cve"]: e for e in base}
    added = 0
    for e in extra:
        if e["cve"] not in by:
            added += 1
        by[e["cve"]] = e
    merged = list(by.values())
    errs = validate(merged)
    if errs:
        print("merge produced invalid data:")
        for e in errs:
            print("  " + e)
        sys.exit(1)
    save(merged, DATA)
    print(f"merged: {len(merged)} total entries ({added} new)")


def cmd_from_csv(path):
    entries = []
    with open(path, newline="") as f:
        for row in csv.DictReader(f):
            entries.append({
                "cve": row["cve"].strip(),
                "title": row["title"].strip(),
                "kbs": [k.strip() for k in row["kbs"].split(";") if k.strip()],
                "os": [o.strip() for o in row["os"].split(";") if o.strip()],
                "severity": row["severity"].strip(),
                "technique": row["technique"].strip(),
                "mitre": row["mitre"].strip(),
            })
    errs = validate(entries)
    if errs:
        print("invalid CSV-derived data:")
        for e in errs:
            print("  " + e)
        sys.exit(1)
    save(entries, DATA)
    print(f"wrote {len(entries)} entries from CSV")


def main():
    if len(sys.argv) < 2:
        print("usage: gen_cves.py validate | merge <file.json> | from-csv <file.csv>")
        sys.exit(1)
    cmd = sys.argv[1]
    if cmd == "validate":
        cmd_validate()
    elif cmd == "merge":
        cmd_merge(sys.argv[2])
    elif cmd == "from-csv":
        cmd_from_csv(sys.argv[2])
    else:
        print("unknown command")
        sys.exit(1)


if __name__ == "__main__":
    main()
