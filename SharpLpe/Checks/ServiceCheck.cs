using System;
using System.Collections.Generic;
using Microsoft.Win32;
using SharpLpe.Models;
using SharpLpe.Util;

namespace SharpLpe.Checks
{
    internal static class ServiceCheck
    {
        public static void Run(CheckContext ctx)
        {
            List<ServiceInfo> services = EnumerateServices();
            foreach (ServiceInfo s in services)
            {
                // 1. Unquoted service path
                if (Helper.IsUnquotedWithSpace(s.ImagePath))
                {
                    ctx.Add(new Finding
                    {
                        Id = "svc-unquoted-" + s.Name,
                        Category = "services",
                        Title = "Service with unquoted path: " + s.Name,
                        Severity = Severity.High,
                        Status = FindingStatus.Confirmed,
                        Detail = "ImagePath: " + s.ImagePath + " (account " + s.Account + ", start=" + s.StartType + ")",
                        Exploitation = "Windows resolves the space-separated path greedily; drop a payload at C:\\Program.exe or the first space-delimited component and restart the service to run as " + s.Account + ".",
                        Reference = "MITRE T1574.009"
                    });
                }

                // 2. Weak service DACL
                List<string> weak = Native.Security.GetWeakServiceDacl(s.Name);
                if (weak.Count > 0)
                {
                    var names = new List<string>();
                    foreach (string w in weak) names.Add(Native.Security.WellKnownName(w));
                    ctx.Add(new Finding
                    {
                        Id = "svc-dacl-" + s.Name,
                        Category = "services",
                        Title = "Service with weak DACL: " + s.Name,
                        Severity = Severity.High,
                        Status = FindingStatus.Confirmed,
                        Detail = "Low-priv principals with change rights: " + string.Join(", ", names.ToArray()),
                        Exploitation = "Reconfigure the service: sc config " + s.Name + " binPath= C:\\Users\\Public\\payload.exe && sc start " + s.Name,
                        Reference = "MITRE T1574.011"
                    });
                }

                // 3. Writable service binary
                if (!string.IsNullOrEmpty(s.ImagePath))
                {
                    string exe = Helper.ExtractExePath(s.ImagePath);
                    if (!string.IsNullOrEmpty(exe) && !IsWindowsPath(exe) &&
                        Helper.IsWritableByLowPriv(exe, ctx.UserSid, ctx.IsAdmin))
                    {
                        ctx.Add(new Finding
                        {
                            Id = "svc-writable-" + s.Name,
                            Category = "services",
                            Title = "Service with writable binary: " + s.Name,
                            Severity = Severity.High,
                            Status = FindingStatus.Confirmed,
                            Detail = "Binary: " + exe + " (account " + s.Account + ")",
                            Exploitation = "Replace the binary with a payload and restart the service (or wait for a reboot).",
                            Reference = "MITRE T1574.010"
                        });
                    }
                }
            }
        }

        private static bool IsWindowsPath(string path)
        {
            string w = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            return path.StartsWith(w, StringComparison.OrdinalIgnoreCase);
        }

        private class ServiceInfo
        {
            public string Name;
            public string ImagePath;
            public string Account;
            public string StartType;
        }

        private static List<ServiceInfo> EnumerateServices()
        {
            var list = new List<ServiceInfo>();
            try
            {
                using (RegistryKey k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services"))
                {
                    if (k == null) return list;
                    foreach (string name in k.GetSubKeyNames())
                    {
                        try
                        {
                            using (RegistryKey sk = k.OpenSubKey(name))
                            {
                                if (sk == null) continue;
                                string ip = sk.GetValue("ImagePath") as string;
                                if (string.IsNullOrEmpty(ip)) continue;
                                string acc = sk.GetValue("ObjectName") as string;
                                object start = sk.GetValue("Start");
                                list.Add(new ServiceInfo
                                {
                                    Name = name,
                                    ImagePath = ip,
                                    Account = string.IsNullOrEmpty(acc) ? "LocalSystem" : acc,
                                    StartType = Convert.ToString(start)
                                });
                            }
                        }
                        catch { }
                    }
                }
            }
            catch { }
            return list;
        }
    }
}
