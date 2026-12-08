using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using SharpLpe.Models;
using SharpLpe.Util;

namespace SharpLpe.Checks
{
    internal static class CveCheck
    {
        public static void Run(CheckContext ctx)
        {
            if (ctx.Cves == null || ctx.Cves.Count == 0) return;
            foreach (CveEntry e in ctx.Cves)
            {
                if (!AffectsOs(e, ctx.OsFamily)) continue;
                if (AnyKbInstalled(e.Kbs, ctx.InstalledKbs)) continue;

                Severity sev = Severity.Medium;
                if (string.Equals(e.Severity, "High", StringComparison.OrdinalIgnoreCase)) sev = Severity.High;
                else if (string.Equals(e.Severity, "Low", StringComparison.OrdinalIgnoreCase)) sev = Severity.Low;
                else if (string.Equals(e.Severity, "Info", StringComparison.OrdinalIgnoreCase)) sev = Severity.Info;

                ctx.Add(new Finding
                {
                    Id = "cve-" + e.Cve,
                    Category = "cves",
                    Title = e.Cve + " - " + e.Title,
                    Severity = sev,
                    Status = FindingStatus.Confirmed,
                    Detail = "Technique: " + e.Technique + "; fixing KB not installed: " + string.Join(", ", e.Kbs),
                    Exploitation = "Missing patch; a public PoC may exist for " + e.Technique + ".",
                    Reference = e.Mitre
                });
            }
        }

        private static bool AffectsOs(CveEntry e, string family)
        {
            if (e.Os == null || e.Os.Length == 0) return true;
            foreach (string o in e.Os)
                if (string.Equals(o, family, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        private static bool AnyKbInstalled(string[] kbs, HashSet<string> installed)
        {
            if (kbs == null) return false;
            foreach (string kb in kbs)
                if (installed.Contains(kb.Trim())) return true;
            return false;
        }

        public static List<CveEntry> LoadEmbedded()
        {
            try
            {
                using (Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream("SharpLpe.Data.cves.json"))
                {
                    if (s == null) return new List<CveEntry>();
                    using (var r = new StreamReader(s))
                        return Parse(r.ReadToEnd());
                }
            }
            catch { return new List<CveEntry>(); }
        }

        public static List<CveEntry> LoadFile(string path)
        {
            try { return Parse(File.ReadAllText(path)); }
            catch { return new List<CveEntry>(); }
        }

        private static List<CveEntry> Parse(string json)
        {
            var list = new List<CveEntry>();
            object root = MiniJson.Parse(json);
            var arr = root as List<object>;
            if (arr == null) return list;
            foreach (object o in arr)
            {
                var d = o as Dictionary<string, object>;
                if (d == null) continue;
                var e = new CveEntry
                {
                    Cve = GetStr(d, "cve"),
                    Title = GetStr(d, "title"),
                    Severity = GetStr(d, "severity"),
                    Technique = GetStr(d, "technique"),
                    Mitre = GetStr(d, "mitre"),
                    Kbs = GetStrArr(d, "kbs"),
                    Os = GetStrArr(d, "os")
                };
                if (!string.IsNullOrEmpty(e.Cve)) list.Add(e);
            }
            return list;
        }

        private static string GetStr(Dictionary<string, object> d, string key)
        {
            object o;
            return d.TryGetValue(key, out o) && o != null ? Convert.ToString(o) : "";
        }

        private static string[] GetStrArr(Dictionary<string, object> d, string key)
        {
            object o;
            if (!d.TryGetValue(key, out o) || o == null) return new string[0];
            var l = o as List<object>;
            if (l == null) return new string[] { Convert.ToString(o) };
            var arr = new List<string>();
            foreach (object x in l) arr.Add(Convert.ToString(x));
            return arr.ToArray();
        }
    }
}
