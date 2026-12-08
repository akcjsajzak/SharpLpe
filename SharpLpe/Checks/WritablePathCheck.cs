using System;
using System.IO;
using SharpLpe.Models;
using SharpLpe.Util;

namespace SharpLpe.Checks
{
    internal static class WritablePathCheck
    {
        public static void Run(CheckContext ctx)
        {
            int n = 0;

            CheckDir(ctx, @"C:\", "Root directory writable", ref n);

            foreach (string baseDir in new[] { @"C:\Program Files", @"C:\Program Files (x86)" })
            {
                try
                {
                    if (!Directory.Exists(baseDir)) continue;
                    foreach (string d in Directory.GetDirectories(baseDir))
                        CheckDir(ctx, d, "Writable directory under " + baseDir, ref n);
                }
                catch { }
            }
        }

        private static void CheckDir(CheckContext ctx, string dir, string title, ref int n)
        {
            if (!Directory.Exists(dir)) return;
            if (!Helper.IsWritableByLowPriv(dir, ctx.UserSid, ctx.IsAdmin)) return;
            n++;
            ctx.Add(new Finding
            {
                Id = "writable-" + n,
                Category = "writable",
                Title = title + ": " + dir,
                Severity = Severity.Medium,
                Status = FindingStatus.Confirmed,
                Detail = "A low-privileged principal can write to this directory.",
                Exploitation = "Stage payloads here or plant DLLs/binaries to hijack privileged execution.",
                Reference = "MITRE T1574"
            });
        }
    }
}
