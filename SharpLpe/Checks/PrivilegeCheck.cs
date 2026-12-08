using System.Collections.Generic;
using SharpLpe.Models;

namespace SharpLpe.Checks
{
    internal static class PrivilegeCheck
    {
        private static readonly Dictionary<string, string> Dangerous = new Dictionary<string, string>
        {
            { "SeImpersonatePrivilege", "Token impersonation -> PrintSpoofer / GodPotato / SweetPotato to SYSTEM" },
            { "SeAssignPrimaryTokenPrivilege", "Token assignment -> potato family to SYSTEM" },
            { "SeBackupPrivilege", "Read any file -> reg save SAM/SYSTEM and dump hashes offline" },
            { "SeRestorePrivilege", "Write to protected paths -> replace binaries / DLLs" },
            { "SeDebugPrivilege", "Attach to SYSTEM processes -> dump LSASS or inject" },
            { "SeLoadDriverPrivilege", "Load a vulnerable kernel driver -> ring-0 LPE" },
            { "SeTakeOwnershipPrivilege", "Take ownership of files/services -> replace them" },
            { "SeCreateTokenPrivilege", "Create an arbitrary token (e.g. SYSTEM)" },
            { "SeTcbPrivilege", "Act as part of the OS (highest privilege)" },
            { "SeEnableDelegationPrivilege", "Impersonate after delegation" },
            { "SeManageVolumePrivilege", "Volume management -> USN journal / snapshot abuse" },
        };

        public static void Run(CheckContext ctx)
        {
            var privs = Native.Security.GetTokenPrivileges();
            foreach (var p in privs)
            {
                if (!Dangerous.ContainsKey(p.Key)) continue;
                ctx.Add(new Finding
                {
                    Id = "priv-" + p.Key,
                    Category = "privileges",
                    Title = "Dangerous token privilege: " + p.Key,
                    Severity = Severity.High,
                    Status = FindingStatus.Confirmed,
                    Detail = p.Value ? "Held and enabled in the current token" : "Held but currently disabled (can usually be enabled)",
                    Exploitation = Dangerous[p.Key],
                    Reference = "MITRE T1134"
                });
            }

            // Full privilege listing as informational context.
            var all = new List<string>();
            foreach (var p in privs) all.Add(p.Key + (p.Value ? "*" : ""));
            ctx.Add(new Finding
            {
                Id = "priv-all",
                Category = "privileges",
                Title = "Token privileges held",
                Severity = Severity.Info,
                Status = FindingStatus.Confirmed,
                Detail = string.Join(", ", all.ToArray()),
                Exploitation = "Only the dangerous privileges listed above are directly useful for escalation.",
                Reference = ""
            });
        }
    }
}
