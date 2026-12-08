using System;
using System.Collections.Generic;
using System.IO;
using SharpLpe.Models;
using SharpLpe.Util;

namespace SharpLpe.Checks
{
    internal static class DllHijackCheck
    {
        private static readonly string[] PhantomDlls =
        {
            "wlbsctrl.dll", "wbemcomn.dll", "fveapi.dll", "userenv.dll",
            "seclogon.dll", "TSMSISrv.dll", "K7UI.dll", "MSVCR100.dll",
            "pku2u.dll", "ksuser.dll", "srclient.dll", "WptsExtensions.dll"
        };

        public static void Run(CheckContext ctx)
        {
            int n = 0;
            var seen = new HashSet<string>();
            string path = Environment.GetEnvironmentVariable("PATH");
            if (!string.IsNullOrEmpty(path))
            {
                foreach (string raw in path.Split(';'))
                {
                    string d = raw.Trim().Trim('"');
                    if (string.IsNullOrEmpty(d) || seen.Contains(d)) continue;
                    seen.Add(d);
                    if (!Directory.Exists(d)) continue;
                    if (Helper.IsWritableByLowPriv(d, ctx.UserSid, ctx.IsAdmin))
                    {
                        n++;
                        ctx.Add(new Finding
                        {
                            Id = "dll-path-" + n,
                            Category = "dll",
                            Title = "Writable directory in PATH: " + d,
                            Severity = Severity.High,
                            Status = FindingStatus.Confirmed,
                            Detail = "A low-privileged principal can create files here.",
                            Exploitation = "Plant a DLL named after a dependency a privileged process loads (search-order hijacking), or a phantom DLL.",
                            Reference = "MITRE T1574.007"
                        });
                    }
                }
            }

            ctx.Add(new Finding
            {
                Id = "dll-phantom",
                Category = "dll",
                Title = "Phantom DLL candidates",
                Severity = Severity.Info,
                Status = FindingStatus.Confirmed,
                Detail = string.Join(", ", PhantomDlls),
                Exploitation = "Well-known DLL names some privileged processes try to load from writable directories.",
                Reference = "MITRE T1574.001"
            });
        }
    }
}
