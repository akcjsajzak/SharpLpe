# SharpLpe

A single-binary, in-process Windows **local privilege escalation scanner** — red-team oriented, **detect-and-report only** (it never performs the escalation).

Built in C# against **.NET Framework 4.8**, compiled to one small `SharpLpe.exe` that runs on any Windows 7 → 11 / Server 2008 → 2022 box with zero dependencies.

## What it scans (10 categories)

| Category | What it detects |
|---|---|
| `privileges` | Dangerous token privileges (`SeImpersonate`, `SeBackup`, `SeDebug`, …) mapped to a concrete technique |
| `services` | Unquoted paths, weak DACLs, writable binaries |
| `registry` | `AlwaysInstallElevated`, AutoLogon credentials, writable autoruns |
| `dll` | Writable `%PATH%` directories, phantom-DLL candidates |
| `uac` | `EnableLUA`, consent behavior, `FilterAdministratorToken`, integrity level, bypass preconditions |
| `tasks` | SYSTEM scheduled tasks with writable action binaries |
| `credentials` | Unattend/sysprep files, `Groups.xml` cpassword, PS history, RDP creds, Credential Manager |
| `cves` | Missing-patch gap vs an embedded KB/CVE table |
| `spooler` | Print Spooler presence/version (PrintNightmare surface) |
| `writable` | Root / Program Files directories writable by low-priv principals |

Each finding carries: `id`, `category`, `title`, `severity` (Info/Low/Medium/High), `status`, `detail`, `exploitation`, `reference`.

## Build

Two supported paths:

**On Windows (or any box with the .NET SDK + .NET Framework reference assemblies):**
```
dotnet build SharpLpe/SharpLpe.csproj -c Release
```

**On Linux with Mono (what this repo was built with):**
```
cd SharpLpe
mcs -sdk:4.8 -target:exe -out:SharpLpe.exe \
    -resource:Data/cves.json,SharpLpe.Data.cves.json \
    $(find . -name '*.cs' | sort)
```

## Usage

```
SharpLpe.exe                      # colorized console, grouped by category
SharpLpe.exe --json               # machine-readable JSON
SharpLpe.exe --category services  # run one category only
SharpLpe.exe --cves custom.json   # use an external CVE table
```

Run it from a standard-user shell for the realistic view; it auto-detects the token/integrity level and flags checks that need elevation.

## CVE table

`Data/cves.json` is the embedded source of truth. Each entry maps a CVE to its fixing KB(s) and affected OS families; the scanner flags a CVE when the OS is affected and none of its fixing KBs is installed.

`tools/gen_cves.py` validates the schema and merges/ingests additional entries (see below). The ~100-entry target is grown incrementally — see `Data/README.md`.

## Test VM

`vm/` contains the provisioning for a deliberately-vulnerable Windows 10 Enterprise LTSC 2021 VM (KVM/libvirt):

- `autounattend.xml` — unattended install, two accounts (`labadmin` admin + `auditor` low-priv), WinRM enabled, DHCP (the harness discovers the IP)
- `seed.ps1` — plants one deliberate finding per category (runs at first boot)
- `build_win_iso.sh` — remasters the LTSC 2021 ISO, baking in `autounattend.xml` + `seed.ps1` (uses `genisoimage -udf`, the method that keeps this ISO bootable)
- `provision.sh` — `virt-install` (SATA disk + e1000 NIC)
- `run_acceptance.py` — acceptance harness: copies the binary in over WinRM, runs the scan as admin and as `auditor` (via a scheduled task), and verifies every seeded finding

```
cd vm
./build_win_iso.sh                # remaster the ISO (~2 min)
./provision.sh                    # Windows installs (~20 min)
python3 run_acceptance.py         # run acceptance after install
```

## Status

Detection-only, red-team enumeration, lab-validated. No auto-exploitation.
