# SharpLpe seed.ps1 — plants LPE misconfigurations for scanner validation.
# Runs elevated at first boot (FirstLogonCommand, auto-logon as labadmin).
$ErrorActionPreference = 'Continue'
$log = 'C:\seed.log'
"--- seed start $(Get-Date) ---" | Out-File $log -Encoding ascii
function Log($m) { $m | Out-File $log -Append -Encoding ascii }

function New-Svc($name, $binPath, $startType) {
    sc.exe create $name binPath= "`"$binPath`"" start= $startType | Out-Null
    Log "created service $name -> $binPath"
}

try {
    # ---- Category 2: Service misconfigurations ----

    # 2a. Unquoted service path (space in path, ImagePath stripped of quotes)
    $dir = 'C:\Program Files\Vuln App'
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    Set-Content -Path "$dir\svc.exe" -Value 'MZ' -NoNewline
    New-Svc 'VulnUnquoted' "$dir\svc.exe" 'auto'
    # strip surrounding quotes -> classic unquoted-path condition
    Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\VulnUnquoted' `
        -Name ImagePath -Value "$dir\svc.exe" -Type ExpandString
    Log "unquoted ImagePath set"

    # 2b. Weak service DACL (grant Users change-config via sdset)
    New-Svc 'VulnWeakDacl' 'C:\Windows\System32\cmd.exe' 'demand'
    $sddl = 'D:(A;;CCDCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCDCLCSWRPWPDTLOCRRC;;;BU)'
    sc.exe sdset VulnWeakDacl $sddl | Out-Null
    Log "weak dacl sdset applied: $sddl"

    # 2c. Writable service binary (service exe in a Users-writable dir)
    $wdir = 'C:\Users\Public\writable'
    New-Item -ItemType Directory -Force -Path $wdir | Out-Null
    Set-Content -Path "$wdir\svc.exe" -Value 'MZ' -NoNewline
    New-Svc 'VulnWritable' "$wdir\svc.exe" 'auto'

    # ---- Category 3: Registry ----
    reg.exe add 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer' /v AlwaysInstallElevated /t REG_DWORD /d 1 /f | Out-Null
    reg.exe add 'HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer' /v AlwaysInstallElevated /t REG_DWORD /d 1 /f | Out-Null
    Log "AlwaysInstallElevated set (HKLM + labadmin HKCU)"

    reg.exe add 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' /v AutoAdminLogon /t REG_SZ /d 1 /f | Out-Null
    reg.exe add 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' /v DefaultUserName /t REG_SZ /d labadmin /f | Out-Null
    reg.exe add 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' /v DefaultPassword /t REG_SZ /d 'Passw0rd!' /f | Out-Null
    Log "AutoLogon creds set"

    # UAC weakening (category 5)
    reg.exe add 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' /v FilterAdministratorToken /t REG_DWORD /d 0 /f | Out-Null
    Log "FilterAdministratorToken=0 set"

    # Allow the low-priv 'auditor' account to use WinRM for the acceptance harness
    net.exe localgroup 'Remote Management Users' auditor /add
    Log "auditor added to Remote Management Users"

    # Restart WinRM so it picks up the new group membership (safe: not running via WinRM)
    Restart-Service WinRM -Force -ErrorAction SilentlyContinue
    Log "WinRM restarted"

    # ---- Category 4: DLL hijacking (writable PATH entry) ----
    $pdir = 'C:\Users\Public\VulnPath'
    New-Item -ItemType Directory -Force -Path $pdir | Out-Null
    $machPath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    if ($machPath -notlike "*$pdir*") {
        [Environment]::SetEnvironmentVariable('Path', "$machPath;$pdir", 'Machine')
    }
    Log "writable PATH entry added: $pdir"

    # ---- Category 6: Scheduled task (SYSTEM task, writable action) ----
    Set-Content -Path "$wdir\payload.bat" -Value '@echo off' -NoNewline
    schtasks.exe /create /tn 'VulnTask' /tr "$wdir\payload.bat" /sc onlogon /ru SYSTEM /f | Out-Null
    Log "scheduled task VulnTask created (SYSTEM, writable action)"

    # ---- Category 7: Credential leftovers (files) ----
    $ua = @"
<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend">
  <settings pass="specialize">
    <component name="Microsoft-Windows-Shell-Setup">
      <AutoLogon>
        <Password><Value>SeededPass123!</Value><PlainText>true</PlainText></Password>
        <Enabled>true</Enabled><Username>administrator</Username>
      </AutoLogon>
    </component>
  </settings>
</unattend>
"@
    $ua | Out-File 'C:\Windows\Panther\Unattend.xml' -Encoding utf8
    $ua | Out-File 'C:\Windows\System32\sysprep\sysprep.xml' -Encoding utf8
    Log "unattend/sysprep credential files dropped"

    $gpp = @"
<?xml version="1.0" encoding="utf-8"?>
<Groups clsid="{3125E937-EB16-4b4c-9934-544FC6D24D26}">
  <User clsid="{DF5F1855-51E5-4d24-8B1A-D9BDE98BA1D1}" name="backup_svc" user="backup_svc" image="2"
        cpassword="edC7xv6fXQV7fJzGpq1R7kY5y0qvQv6Q3PtH1z9Yc+8" changed="2021-01-01 00:00:00"/>
</Groups>
"@
    New-Item -ItemType Directory -Force -Path 'C:\ProgramData\Microsoft\Group Policy' | Out-Null
    $gpp | Out-File 'C:\ProgramData\Microsoft\Group Policy\Groups.xml' -Encoding utf8
    Log "Groups.xml (GPP cpassword) dropped"

    # ---- Category 10: Writable filesystem ACLs ----
    $vdir = 'C:\Program Files\VulnDir'
    New-Item -ItemType Directory -Force -Path $vdir | Out-Null
    icacls.exe $vdir /grant 'Users:(OI)(CI)M' /T | Out-Null
    Log "writable ACL granted on $vdir"

    # ---- Category 9: Print Spooler ----
    Set-Service Spooler -StartupType Automatic -EA 0
    Start-Service Spooler -EA 0
    Log "spooler ensured running"

    Log "--- seed complete $(Get-Date) ---"
} catch {
    Log "SEED ERROR: $_"
}
