using System;
using System.Collections.Generic;
using System.IO;
using Microsoft.Win32;
using SharpLpe.Models;

namespace SharpLpe.Checks
{
    internal static class CredentialCheck
    {
        private static readonly string[] UnattendPaths =
        {
            @"C:\unattend.xml",
            @"C:\Windows\Panther\Unattend.xml",
            @"C:\Windows\Panther\Unattended.xml",
            @"C:\Windows\Panther\Unattend\Unattended.xml",
            @"C:\Windows\System32\sysprep\sysprep.xml",
            @"C:\Windows\sysprep\sysprep.xml"
        };

        public static void Run(CheckContext ctx)
        {
            CheckUnattendFiles(ctx);
            CheckGroupsXml(ctx);
            CheckPsHistory(ctx);
            CheckRdpCreds(ctx);
            CheckCredManager(ctx);
        }

        private static void CheckUnattendFiles(CheckContext ctx)
        {
            foreach (string p in UnattendPaths)
            {
                try
                {
                    if (!File.Exists(p)) continue;
                    string content = File.ReadAllText(p);
                    if (content.IndexOf("Password", StringComparison.OrdinalIgnoreCase) < 0 &&
                        content.IndexOf("AdministratorPassword", StringComparison.OrdinalIgnoreCase) < 0) continue;
                    ctx.Add(new Finding
                    {
                        Id = "cred-unattend-" + Path.GetFileName(p),
                        Category = "credentials",
                        Title = "Unattended install file with embedded credentials: " + p,
                        Severity = Severity.High,
                        Status = FindingStatus.Confirmed,
                        Detail = "File contains a plaintext Password/AdministratorPassword element.",
                        Exploitation = "Extract the password from the file to authenticate as the stored account.",
                        Reference = "MITRE T1552.001"
                    });
                }
                catch { }
            }
        }

        private static void CheckGroupsXml(CheckContext ctx)
        {
            string[] roots =
            {
                @"C:\Windows\SYSVOL\domain\Policies",
                @"C:\Windows\SYSVOL",
                @"C:\ProgramData"
            };
            var searched = new HashSet<string>();
            int n = 0;
            foreach (string root in roots)
            {
                try
                {
                    if (!Directory.Exists(root)) continue;
                    foreach (string f in SafeGetFiles(root))
                    {
                        if (searched.Contains(f)) continue;
                        searched.Add(f);
                        if (!f.EndsWith("Groups.xml", StringComparison.OrdinalIgnoreCase)) continue;
                        string content = File.ReadAllText(f);
                        if (content.IndexOf("cpassword", StringComparison.OrdinalIgnoreCase) < 0) continue;
                        n++;
                        ctx.Add(new Finding
                        {
                            Id = "cred-gpp-" + n,
                            Category = "credentials",
                            Title = "GPP Groups.xml with cpassword: " + f,
                            Severity = Severity.High,
                            Status = FindingStatus.Confirmed,
                            Detail = "Contains a cpassword attribute (AES-encrypted with the publicly known key).",
                            Exploitation = "Decrypt cpassword (gpp-decrypt) to recover the local account password.",
                            Reference = "MITRE T1552.006"
                        });
                    }
                }
                catch { }
            }
        }

        private static IEnumerable<string> SafeGetFiles(string root)
        {
            var result = new List<string>();
            CollectFiles(root, "Groups.xml", result);
            return result;
        }

        private static void CollectFiles(string dir, string pattern, List<string> acc)
        {
            try
            {
                acc.AddRange(Directory.GetFiles(dir, pattern));
                foreach (string sub in Directory.GetDirectories(dir))
                {
                    try
                    {
                        // Skip junctions/symlinks (C:\ProgramData has self-referential
                        // junctions like "Application Data" -> C:\ProgramData).
                        if ((File.GetAttributes(sub) & FileAttributes.ReparsePoint) != 0) continue;
                        CollectFiles(sub, pattern, acc);
                    }
                    catch { }
                }
            }
            catch { }
        }

        private static void CheckPsHistory(CheckContext ctx)
        {
            try
            {
                string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
                string history = Path.Combine(appData, @"Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt");
                if (File.Exists(history))
                {
                    string content = File.ReadAllText(history);
                    if (content.IndexOf("pass", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        content.IndexOf("credential", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        ctx.Add(new Finding
                        {
                            Id = "cred-pshistory",
                            Category = "credentials",
                            Title = "PowerShell history may contain credentials",
                            Severity = Severity.Medium,
                            Status = FindingStatus.Confirmed,
                            Detail = history,
                            Exploitation = "Review the history file for plaintext passwords or secrets pasted at the console.",
                            Reference = "MITRE T1552.003"
                        });
                    }
                }
            }
            catch { }
        }

        private static void CheckRdpCreds(CheckContext ctx)
        {
            try
            {
                using (RegistryKey k = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Terminal Server Client\Servers"))
                {
                    if (k == null || k.GetSubKeyNames().Length == 0) return;
                    ctx.Add(new Finding
                    {
                        Id = "cred-rdp",
                        Category = "credentials",
                        Title = "Saved RDP connection credentials",
                        Severity = Severity.Medium,
                        Status = FindingStatus.Confirmed,
                        Detail = string.Join(", ", k.GetSubKeyNames()),
                        Exploitation = "Saved RDP targets may hold reusable credentials in Credential Manager.",
                        Reference = "MITRE T1552"
                    });
                }
            }
            catch { }
        }

        private static void CheckCredManager(CheckContext ctx)
        {
            try
            {
                uint count;
                IntPtr creds;
                if (!Native.Win32.CredEnumerateW(null, 0, out count, out creds) || creds == IntPtr.Zero) return;
                var targets = new List<string>();
                try
                {
                    for (uint i = 0; i < count; i++)
                    {
                        IntPtr p = IntPtr.Add(creds, (int)(i * System.Runtime.InteropServices.Marshal.SizeOf(typeof(Native.CREDENTIAL))));
                        Native.CREDENTIAL c = (Native.CREDENTIAL)System.Runtime.InteropServices.Marshal.PtrToStructure(p, typeof(Native.CREDENTIAL));
                        if (c.TargetName != IntPtr.Zero)
                        {
                            string t = System.Runtime.InteropServices.Marshal.PtrToStringUni(c.TargetName);
                            if (!string.IsNullOrEmpty(t) && !targets.Contains(t)) targets.Add(t);
                        }
                    }
                }
                finally { Native.Win32.CredFree(creds); }

                if (targets.Count > 0)
                {
                    ctx.Add(new Finding
                    {
                        Id = "cred-manager",
                        Category = "credentials",
                        Title = "Stored credentials in Credential Manager",
                        Severity = Severity.Medium,
                        Status = FindingStatus.Confirmed,
                        Detail = string.Join(", ", targets.ToArray()),
                        Exploitation = "Stored credentials may be reused (runas /savecred) or dumped.",
                        Reference = "MITRE T1555"
                    });
                }
            }
            catch { }
        }
    }
}
