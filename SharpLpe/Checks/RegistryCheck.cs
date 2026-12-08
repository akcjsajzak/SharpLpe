using System;
using Microsoft.Win32;
using SharpLpe.Models;
using SharpLpe.Util;

namespace SharpLpe.Checks
{
    internal static class RegistryCheck
    {
        public static void Run(CheckContext ctx)
        {
            // AlwaysInstallElevated (both hives must be set)
            int hklm = ReadDword(Registry.LocalMachine, @"SOFTWARE\Policies\Microsoft\Windows\Installer", "AlwaysInstallElevated");
            int hkcu = ReadDword(Registry.CurrentUser, @"SOFTWARE\Policies\Microsoft\Windows\Installer", "AlwaysInstallElevated");
            if (hklm == 1 && hkcu == 1)
            {
                ctx.Add(new Finding
                {
                    Id = "reg-aie",
                    Category = "registry",
                    Title = "AlwaysInstallElevated is enabled (HKLM + HKCU)",
                    Severity = Severity.High,
                    Status = FindingStatus.Confirmed,
                    Detail = "Both AlwaysInstallElevated keys are set to 1 for the current user.",
                    Exploitation = "Install a malicious MSI as SYSTEM: msiexec /quiet /qn /i C:\\Users\\Public\\payload.msi",
                    Reference = "MITRE T1218.007"
                });
            }
            else if (hklm == 1 || hkcu == 1)
            {
                ctx.Add(new Finding
                {
                    Id = "reg-aie-partial",
                    Category = "registry",
                    Title = "AlwaysInstallElevated partially enabled",
                    Severity = Severity.Medium,
                    Status = FindingStatus.Confirmed,
                    Detail = "HKLM=" + hklm + " HKCU=" + hkcu,
                    Exploitation = "Both hives must be 1; the missing one is not set for the current user context.",
                    Reference = "MITRE T1218.007"
                });
            }

            // AutoLogon credentials
            int autoLogon = ReadDword(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "AutoAdminLogon");
            string autoUser = ReadString(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "DefaultUserName");
            string autoPass = ReadString(Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", "DefaultPassword");
            if (autoLogon == 1 && !string.IsNullOrEmpty(autoPass))
            {
                ctx.Add(new Finding
                {
                    Id = "reg-autologon",
                    Category = "registry",
                    Title = "AutoLogon with plaintext password configured",
                    Severity = Severity.High,
                    Status = FindingStatus.Confirmed,
                    Detail = "DefaultUserName=" + autoUser + " DefaultPassword=" + autoPass,
                    Exploitation = "The machine auto-logs on as " + autoUser + "; the plaintext password is readable from the Winlogon registry key.",
                    Reference = "MITRE T1552.002"
                });
            }

            // Autorun entries pointing at writable binaries
            CheckAutoruns(ctx, Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKLM\\Run");
            CheckAutoruns(ctx, Registry.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM\\RunOnce");
            CheckAutoruns(ctx, Registry.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "HKCU\\Run");
            CheckAutoruns(ctx, Registry.CurrentUser, @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU\\RunOnce");
        }

        private static void CheckAutoruns(CheckContext ctx, RegistryKey hive, string path, string label)
        {
            try
            {
                using (RegistryKey k = hive.OpenSubKey(path))
                {
                    if (k == null) return;
                    foreach (string name in k.GetValueNames())
                    {
                        string val = k.GetValue(name) as string;
                        if (string.IsNullOrEmpty(val)) continue;
                        string exe = Helper.ExtractExePath(val);
                        if (string.IsNullOrEmpty(exe)) continue;
                        if (Helper.IsWritableByLowPriv(exe, ctx.UserSid, ctx.IsAdmin))
                        {
                            ctx.Add(new Finding
                            {
                                Id = "reg-autorun-" + name,
                                Category = "registry",
                                Title = "Autorun entry with writable binary: " + name,
                                Severity = Severity.High,
                                Status = FindingStatus.Confirmed,
                                Detail = label + " -> " + val + " (binary " + exe + " is writable)",
                                Exploitation = "Replace the binary with a payload; it runs at next logon in the user's (or admin's) context.",
                                Reference = "MITRE T1547.001"
                            });
                        }
                    }
                }
            }
            catch { }
        }

        private static int ReadDword(RegistryKey hive, string path, string value)
        {
            try
            {
                using (RegistryKey k = hive.OpenSubKey(path))
                {
                    object o = k != null ? k.GetValue(value) : null;
                    return o != null ? Convert.ToInt32(o) : -1;
                }
            }
            catch { return -1; }
        }

        private static string ReadString(RegistryKey hive, string path, string value)
        {
            try
            {
                using (RegistryKey k = hive.OpenSubKey(path))
                {
                    object o = k != null ? k.GetValue(value) : null;
                    return o != null ? Convert.ToString(o) : "";
                }
            }
            catch { return ""; }
        }
    }
}
