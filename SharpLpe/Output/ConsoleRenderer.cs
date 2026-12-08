using System;
using System.Collections.Generic;
using System.Linq;
using SharpLpe.Models;

namespace SharpLpe.Output
{
    internal static class ConsoleRenderer
    {
        public static void Render(List<Finding> findings, CheckContext ctx)
        {
            Console.WriteLine("SharpLpe - Windows local privilege escalation scanner (detect-only)");
            Console.WriteLine("OS: " + ctx.OsProductName + " build " + ctx.OsBuild + "." + ctx.OsUbr + " (" + ctx.OsFamily + ")");
            Console.WriteLine("User: " + ctx.UserName + "  Integrity: " + ctx.IntegrityLabel + "  Admin: " + ctx.IsAdmin);
            Console.WriteLine();

            var groups = findings.GroupBy(f => f.Category).OrderBy(g => g.Key);
            foreach (var g in groups)
            {
                Console.WriteLine("=== " + g.Key + " ===");
                foreach (var f in g.OrderByDescending(x => (int)x.Severity).ThenBy(x => x.Title))
                    WriteFinding(f);
                Console.WriteLine();
            }
        }

        private static void WriteFinding(Finding f)
        {
            ConsoleColor color = ConsoleColor.Gray;
            switch (f.Severity)
            {
                case Severity.High: color = ConsoleColor.Red; break;
                case Severity.Medium: color = ConsoleColor.Yellow; break;
                case Severity.Low: color = ConsoleColor.Cyan; break;
                case Severity.Info: color = ConsoleColor.DarkGray; break;
            }

            string suffix = f.Status == FindingStatus.RequiresElevation ? " (requires elevation)" : "";
            try { Console.ForegroundColor = color; } catch { }
            Console.WriteLine("[" + SeverityStr(f.Severity) + "] " + f.Title + suffix);
            try { Console.ResetColor(); } catch { }
            if (!string.IsNullOrEmpty(f.Detail)) Console.WriteLine("    detail : " + f.Detail);
            if (!string.IsNullOrEmpty(f.Exploitation)) Console.WriteLine("    exploit: " + f.Exploitation);
            if (!string.IsNullOrEmpty(f.Reference)) Console.WriteLine("    ref    : " + f.Reference);
        }

        private static string SeverityStr(Severity s)
        {
            switch (s)
            {
                case Severity.High: return "HIGH";
                case Severity.Medium: return "MED ";
                case Severity.Low: return "LOW ";
                default: return "INFO";
            }
        }
    }
}
