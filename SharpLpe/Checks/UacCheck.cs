using System;
using Microsoft.Win32;
using SharpLpe.Models;

namespace SharpLpe.Checks
{
    internal static class UacCheck
    {
        public static void Run(CheckContext ctx)
        {
            int enableLua = ReadDword(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA");
            int consent = ReadDword(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "ConsentPromptBehaviorAdmin");
            int filterToken = ReadDword(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "FilterAdministratorToken");

            ctx.Add(new Finding
            {
                Id = "uac-integrity",
                Category = "uac",
                Title = "Current process integrity level: " + ctx.IntegrityLabel,
                Severity = Severity.Info,
                Status = FindingStatus.Confirmed,
                Detail = "RID=" + ctx.IntegrityRid + " user=" + ctx.UserName + " isAdmin=" + ctx.IsAdmin,
                Exploitation = ctx.Elevated ? "Already elevated." : "Running at medium integrity; elevation required for admin-level actions.",
                Reference = "MITRE T1134"
            });

            if (enableLua == 0)
            {
                ctx.Add(new Finding
                {
                    Id = "uac-disabled",
                    Category = "uac",
                    Title = "UAC is disabled (EnableLUA=0)",
                    Severity = Severity.High,
                    Status = FindingStatus.Confirmed,
                    Detail = "EnableLUA=0 means all processes run with the full admin token.",
                    Exploitation = "Any admin-triggered process runs elevated without prompting.",
                    Reference = "MITRE T1548.002"
                });
            }

            if (enableLua != 0 && filterToken == 0)
            {
                ctx.Add(new Finding
                {
                    Id = "uac-filtertoken",
                    Category = "uac",
                    Title = "FilterAdministratorToken=0 (UAC weakening)",
                    Severity = Severity.Medium,
                    Status = FindingStatus.Confirmed,
                    Detail = "FilterAdministratorToken=0 with UAC enabled.",
                    Exploitation = "Weakens UAC; admin tokens are not filtered in some remote/admin scenarios.",
                    Reference = "MITRE T1548.002"
                });
            }

            if (consent == 0)
            {
                ctx.Add(new Finding
                {
                    Id = "uac-consent0",
                    Category = "uac",
                    Title = "ConsentPromptBehaviorAdmin=0 (elevate without prompting)",
                    Severity = Severity.Medium,
                    Status = FindingStatus.Confirmed,
                    Detail = "ConsentPromptBehaviorAdmin=0.",
                    Exploitation = "Admin elevation requests are auto-approved without a consent prompt.",
                    Reference = "MITRE T1548.002"
                });
            }

            if (ctx.IsAdmin && !ctx.Elevated)
            {
                ctx.Add(new Finding
                {
                    Id = "uac-bypass-available",
                    Category = "uac",
                    Title = "Medium-integrity admin: UAC bypass likely available",
                    Severity = Severity.Medium,
                    Status = FindingStatus.Confirmed,
                    Detail = "Running as a member of Administrators at medium integrity.",
                    Exploitation = "fodhelper.exe / eventvwr.exe / CMSTP UAC bypasses are commonly available to reach high integrity.",
                    Reference = "MITRE T1548.002"
                });
            }
        }

        private static int ReadDword(string path, string value)
        {
            try
            {
                using (RegistryKey k = Registry.LocalMachine.OpenSubKey(path))
                {
                    object o = k != null ? k.GetValue(value) : null;
                    return o != null ? Convert.ToInt32(o) : -1;
                }
            }
            catch { return -1; }
        }
    }
}
