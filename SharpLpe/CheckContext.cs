using System;
using System.Collections.Generic;
using System.Security.Principal;
using SharpLpe.Models;
using SharpLpe.Native;

namespace SharpLpe
{
    internal class CheckContext
    {
        public readonly List<Finding> Findings = new List<Finding>();
        public string UserName;
        public string UserSid;
        public bool IsAdmin;
        public int IntegrityRid = -1;
        public string IntegrityLabel = "Unknown";
        public bool Elevated;
        public string OsBuild = "";
        public string OsUbr = "";
        public string OsVersion = "";
        public string OsProductName = "";
        public string OsFamily = "";
        public HashSet<string> InstalledKbs = new HashSet<string>();
        public List<CveEntry> Cves = new List<CveEntry>();

        public void InitIdentity()
        {
            try
            {
                var ident = WindowsIdentity.GetCurrent();
                UserName = ident.Name;
                UserSid = ident.User != null ? ident.User.Value : "";
                var principal = new WindowsPrincipal(ident);
                IsAdmin = principal.IsInRole(WindowsBuiltInRole.Administrator) ||
                          principal.IsInRole("S-1-5-32-544");
            }
            catch { UserName = Environment.UserName; UserSid = ""; IsAdmin = false; }

            IntegrityRid = Security.GetIntegrityRid();
            switch (IntegrityRid)
            {
                case 0x4000: IntegrityLabel = "System"; Elevated = true; break;
                case 0x3000: IntegrityLabel = "High"; Elevated = true; break;
                case 0x2000: IntegrityLabel = "Medium"; Elevated = false; break;
                case 0x1000: IntegrityLabel = "Low"; Elevated = false; break;
                default: IntegrityLabel = "Unknown"; Elevated = false; break;
            }
        }

        public void InitOsInfo()
        {
            try
            {
                OsVersion = Environment.OSVersion.Version.ToString();
            }
            catch { }
            try
            {
                using (var k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(
                    @"SOFTWARE\Microsoft\Windows NT\CurrentVersion"))
                {
                    if (k != null)
                    {
                        OsBuild = Convert.ToString(k.GetValue("CurrentBuild"));
                        OsUbr = Convert.ToString(k.GetValue("UBR"));
                        OsProductName = Convert.ToString(k.GetValue("ProductName"));
                        string type = Convert.ToString(k.GetValue("InstallationType"));
                        OsFamily = ComputeOsFamily(OsBuild, type);
                    }
                }
            }
            catch { }
        }

        private static string ComputeOsFamily(string build, string installationType)
        {
            int b = 0;
            int.TryParse(build, out b);
            bool server = string.Equals(installationType, "Server", StringComparison.OrdinalIgnoreCase)
                          || string.Equals(installationType, "Server Core", StringComparison.OrdinalIgnoreCase)
                          || string.Equals(installationType, "Domain Controller", StringComparison.OrdinalIgnoreCase);
            if (server)
            {
                if (b >= 20348) return "srv2022";
                if (b >= 17763) return "srv2019";
                if (b >= 14393) return "srv2016";
                if (b >= 9600) return "srv2012";
                return "srv2008";
            }
            if (b >= 22000) return "win11";
            if (b >= 10240) return "win10";
            if (b >= 9600) return "win8";
            return "win7";
        }

        public void InitInstalledKbs()
        {
            // Component Based Servicing package names carry the KB number (e.g. Package_for_KB5004945~...).
            try
            {
                using (var k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(
                    @"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages"))
                {
                    if (k != null)
                    {
                        foreach (string name in k.GetSubKeyNames())
                        {
                            int idx = name.IndexOf("KB", StringComparison.OrdinalIgnoreCase);
                            if (idx < 0) continue;
                            string num = "";
                            for (int j = idx + 2; j < name.Length && char.IsDigit(name[j]); j++)
                                num += name[j];
                            if (num.Length >= 6) InstalledKbs.Add(num);
                        }
                    }
                }
            }
            catch { }
        }

        public void Add(Finding f) { Findings.Add(f); }
    }
}
