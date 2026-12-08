using System;
using SharpLpe.Checks;
using SharpLpe.Output;

namespace SharpLpe
{
    internal static class Program
    {
        private static int Main(string[] args)
        {
            bool json = false;
            string category = null;
            string cvesPath = null;

            for (int i = 0; i < args.Length; i++)
            {
                string a = args[i].ToLowerInvariant();
                if (a == "--json") json = true;
                else if (a == "--help" || a == "-h") { Usage(); return 0; }
                else if (a == "--category" && i + 1 < args.Length) category = args[++i].ToLowerInvariant();
                else if (a == "--cves" && i + 1 < args.Length) cvesPath = args[++i];
            }

            var ctx = new CheckContext();
            ctx.InitIdentity();
            ctx.InitOsInfo();
            ctx.InitInstalledKbs();

            ctx.Cves = !string.IsNullOrEmpty(cvesPath)
                ? CveCheck.LoadFile(cvesPath)
                : CveCheck.LoadEmbedded();

            RunChecks(ctx, category);

            if (json)
                Console.WriteLine(JsonOutput.Render(ctx.Findings, ctx));
            else
                ConsoleRenderer.Render(ctx.Findings, ctx);

            return 0;
        }

        private static void RunChecks(CheckContext ctx, string category)
        {
            bool all = string.IsNullOrEmpty(category);
            if (all || category == "privileges") PrivilegeCheck.Run(ctx);
            if (all || category == "services") ServiceCheck.Run(ctx);
            if (all || category == "registry") RegistryCheck.Run(ctx);
            if (all || category == "dll") DllHijackCheck.Run(ctx);
            if (all || category == "uac") UacCheck.Run(ctx);
            if (all || category == "tasks") ScheduledTaskCheck.Run(ctx);
            if (all || category == "credentials") CredentialCheck.Run(ctx);
            if (all || category == "cves") CveCheck.Run(ctx);
            if (all || category == "spooler") PrintSpoolerCheck.Run(ctx);
            if (all || category == "writable") WritablePathCheck.Run(ctx);
        }

        private static void Usage()
        {
            Console.WriteLine("SharpLpe - Windows local privilege escalation scanner (detect-only)");
            Console.WriteLine("Usage: SharpLpe.exe [--json] [--category <name>] [--cves <path>]");
            Console.WriteLine("  --json             emit machine-readable JSON");
            Console.WriteLine("  --category <name>  run one category: privileges|services|registry|dll|uac|tasks|credentials|cves|spooler|writable");
            Console.WriteLine("  --cves <path>      use an external cves.json instead of the embedded table");
        }
    }
}
