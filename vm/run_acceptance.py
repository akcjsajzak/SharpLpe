#!/usr/bin/env python3
"""SharpLpe acceptance: admin scan via WinRM + low-priv scan via scheduled task."""
import functools
import http.server
import json
import os
import re
import subprocess
import threading
import time

import winrm

VM_NAME = "VULN1"
CONNECT = "qemu:///system"
ADMIN = ("labadmin", "Passw0rd!")
AUDITOR = ("auditor", "Audit0r!")
EXE = "/home/bertrand/privesc/SharpLpe/SharpLpe.exe"
HOST_IP = "192.168.122.1"
HTTP_PORT = 8002


def get_ip():
    out = subprocess.check_output(["virsh", "-c", CONNECT, "domifaddr", VM_NAME],
                                  text=True, stderr=subprocess.DEVNULL)
    m = re.search(r"ipv4\s+(\d+\.\d+\.\d+\.\d+)", out)
    return m.group(1) if m else None


def admin_session(ip):
    return winrm.Session(f"http://{ip}:5985/wsman", auth=ADMIN, transport="ntlm",
                         read_timeout_sec=120, operation_timeout_sec=90)


def ps(s, script):
    r = s.run_ps(script)
    return r.std_out.decode("utf-8", "replace"), r.std_err.decode("utf-8", "replace")


def cmd(s, c):
    r = s.run_cmd(c)
    return r.std_out.decode("utf-8", "replace"), r.std_err.decode("utf-8", "replace")


def serve():
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=os.path.dirname(EXE))
    srv = http.server.ThreadingHTTPServer((HOST_IP, HTTP_PORT), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def main():
    ip = get_ip()
    print(f"[*] IP={ip}", flush=True)
    s = admin_session(ip)
    print(f"[*] admin whoami={cmd(s, 'whoami')[0].strip()}", flush=True)
    srv = serve()

    out, _ = ps(s, "Invoke-WebRequest -Uri 'http://%s:%d/SharpLpe.exe' -OutFile 'C:\\Users\\Public\\SharpLpe.exe' -UseBasicParsing; (Get-Item 'C:\\Users\\Public\\SharpLpe.exe').Length" % (HOST_IP, HTTP_PORT))
    print(f"[*] copied binary size={out.strip()}", flush=True)

    # supplementary HKLM seeds (idempotent)
    cmd(s, 'reg add "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System" /v FilterAdministratorToken /t REG_DWORD /d 0 /f')
    sddl = "D:(A;;CCDCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCDCLCSWRPWPDTLOCRRC;;;BU)"
    cmd(s, f'sc.exe sdset VulnWeakDacl "{sddl}"')

    # ---- admin scan ----
    out, _ = cmd(s, "C:\\Users\\Public\\SharpLpe.exe --json")
    admin_json = out
    print(f"[*] admin scan bytes={len(out)}", flush=True)

    # ---- low-priv (auditor) scan via scheduled task ----
    out, err = ps(s, r"""
$sid=(Get-LocalUser auditor).SID.Value
secedit /export /cfg C:\Windows\Temp\secpol.cfg | Out-Null
$c = Get-Content C:\Windows\Temp\secpol.cfg
$c = $c | ForEach-Object { if ($_ -match '^SeBatchLogonRight') { $_ + ',*' + $sid } else { $_ } }
$c | Set-Content C:\Windows\Temp\secpol.cfg
secedit /configure /db C:\Windows\Temp\secpol.sdb /cfg C:\Windows\Temp\secpol.cfg /areas USER_RIGHTS | Out-Null
'granted batch logon to ' + $sid
""")
    print(f"[*] secedit: {out.strip()} {err.strip()[:100]}", flush=True)

    # set auditor HKCU AlwaysInstallElevated (user-level seed)
    cmd(s, 'schtasks /create /tn SeedAuditorHKCU /tr "cmd /c reg add HKCU\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer /v AlwaysInstallElevated /t REG_DWORD /d 1 /f" /sc once /st 23:58 /ru auditor /rp Audit0r! /f')
    cmd(s, 'schtasks /run /tn SeedAuditorHKCU')
    time.sleep(10)

    # run scanner as auditor
    cmd(s, 'del C:\\Users\\Public\\auditor.json 2>nul')
    cmd(s, 'schtasks /create /tn ScanAuditor /tr "cmd /c C:\\Users\\Public\\SharpLpe.exe --json > C:\\Users\\Public\\auditor.json 2>&1" /sc once /st 23:59 /ru auditor /rp Audit0r! /f')
    cmd(s, 'schtasks /run /tn ScanAuditor')
    time.sleep(25)
    out, err = cmd(s, 'type C:\\Users\\Public\\auditor.json')
    auditor_json = out
    print(f"[*] auditor scan bytes={len(auditor_json)} err={err.strip()[:80]}", flush=True)

    os.makedirs("/home/bertrand/privesc/vm/results", exist_ok=True)
    open("/home/bertrand/privesc/vm/results/admin.json", "w").write(admin_json)
    open("/home/bertrand/privesc/vm/results/auditor.json", "w").write(auditor_json)

    a = json.loads(admin_json)
    b = json.loads(auditor_json) if auditor_json.strip().startswith("{") else {"findings": []}

    expected = [
        ("svc-unquoted-VulnUnquoted", "High", "unquoted service path"),
        ("svc-dacl-VulnWeakDacl", "High", "weak service DACL"),
        ("svc-writable-VulnWritable", "High", "writable service binary"),
        ("reg-aie", "High", "AlwaysInstallElevated"),
        ("reg-autologon", "High", "AutoLogon plaintext creds"),
        ("dll-path-", "High", "writable PATH dir"),
        ("task-writable-", "High", "SYSTEM task writable action"),
        ("cred-unattend-", "High", "unattend creds"),
        ("cred-gpp-", "High", "Groups.xml cpassword"),
        ("uac-filtertoken", "Medium", "FilterAdministratorToken=0"),
        ("cve-CVE-", "High", "missing-patch CVE"),
        ("spooler-status", "Info", "spooler running"),
    ]

    def find(prefix, data):
        return [f for f in data["findings"] if f["id"].startswith(prefix)]

    print("\n=== ACCEPTANCE ===", flush=True)
    all_ok = True
    for prefix, sev, note in expected:
        ia = find(prefix, a)
        ib = find(prefix, b)
        where = []
        if ia: where.append("admin")
        if ib: where.append("auditor")
        ok = bool(ia or ib)
        if not ok: all_ok = False
        sev_ok = all(f["severity"] == sev for f in ia + ib)
        print(f"  [{'PASS' if ok else 'FAIL'}] {prefix:<28} ({note:<26}) found={where} severity_ok={sev_ok}", flush=True)

    print(f"\n{'ALL PASSED' if all_ok else 'SOME FAILED'} - admin={len(a['findings'])} auditor={len(b['findings'])}", flush=True)
    srv.shutdown()
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
