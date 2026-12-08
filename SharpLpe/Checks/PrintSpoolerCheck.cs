using System;
using System.Diagnostics;
using Microsoft.Win32;
using SharpLpe.Models;
using SharpLpe.Util;

namespace SharpLpe.Checks
{
    internal static class PrintSpoolerCheck
    {
        public static void Run(CheckContext ctx)
        {
            string imagePath = null;
            int start = -1;
            try
            {
                using (RegistryKey k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\Spooler"))
                {
                    if (k != null)
                    {
                        imagePath = k.GetValue("ImagePath") as string;
                        object s = k.GetValue("Start");
                        if (s != null) start = Convert.ToInt32(s);
                    }
                }
            }
            catch { }

            if (imagePath == null)
            {
                ctx.Add(new Finding
                {
                    Id = "spooler-absent",
                    Category = "spooler",
                    Title = "Print Spooler service not present",
                    Severity = Severity.Info,
                    Status = FindingStatus.Confirmed,
                    Detail = "No Spooler service key found.",
                    Exploitation = "N/A",
                    Reference = ""
                });
                return;
            }

            string exe = Helper.ExtractExePath(imagePath);
            string version = "";
            try { version = FileVersionInfo.GetVersionInfo(Environment.ExpandEnvironmentVariables(exe)).FileVersion; }
            catch { }

            bool running = false;
            try { running = Process.GetProcessesByName("spoolsv").Length > 0; }
            catch { }

            ctx.Add(new Finding
            {
                Id = "spooler-status",
                Category = "spooler",
                Title = "Print Spooler: " + (running ? "running" : "not running") + " (start=" + start + ")",
                Severity = Severity.Info,
                Status = FindingStatus.Confirmed,
                Detail = "spoolsv.exe version " + version,
                Exploitation = "A running Spooler is the attack surface for PrintNightmare (CVE-2021-34527) and related spooler bugs.",
                Reference = "MITRE T1547.012"
            });
        }
    }
}
