using System;
using System.Collections.Generic;
using System.IO;
using System.Xml;
using SharpLpe.Models;
using SharpLpe.Util;

namespace SharpLpe.Checks
{
    internal static class ScheduledTaskCheck
    {
        public static void Run(CheckContext ctx)
        {
            string dir;
            try
            {
                dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "Tasks");
            }
            catch { return; }
            if (!Directory.Exists(dir)) return;

            var files = new List<string>();
            SafeEnumerate(dir, "*", files);

            int n = 0;
            foreach (string f in files)
            {
                try
                {
                    var doc = new XmlDocument();
                    doc.Load(f);
                    var ns = new XmlNamespaceManager(doc.NameTable);
                    ns.AddNamespace("t", "http://schemas.microsoft.com/windows/2004/02/mit/task");

                    bool runsAsSystem = false;
                    foreach (XmlNode un in doc.SelectNodes("//t:UserId", ns))
                    {
                        string u = un.InnerText.Trim();
                        if (u == "S-1-5-18" || u == "SYSTEM") { runsAsSystem = true; break; }
                    }
                    if (!runsAsSystem) continue;

                    foreach (XmlNode cn in doc.SelectNodes("//t:Command", ns))
                    {
                        string cmd = cn.InnerText;
                        if (string.IsNullOrEmpty(cmd)) continue;
                        string exe = Helper.ExtractExePath(cmd);
                        if (string.IsNullOrEmpty(exe)) continue;
                        if (Helper.IsWritableByLowPriv(exe, ctx.UserSid, ctx.IsAdmin))
                        {
                            n++;
                            string taskName = Path.GetFileNameWithoutExtension(f);
                            ctx.Add(new Finding
                            {
                                Id = "task-writable-" + n,
                                Category = "tasks",
                                Title = "SYSTEM scheduled task with writable action: " + taskName,
                                Severity = Severity.High,
                                Status = FindingStatus.Confirmed,
                                Detail = "Action: " + cmd + " (writable by low-priv)",
                                Exploitation = "Replace the action binary with a payload; it runs as SYSTEM at the next trigger.",
                                Reference = "MITRE T1053.005"
                            });
                        }
                    }
                }
                catch { }
            }
        }

        private static void SafeEnumerate(string dir, string pattern, List<string> acc)
        {
            try
            {
                acc.AddRange(Directory.GetFiles(dir, pattern));
                foreach (string sub in Directory.GetDirectories(dir))
                {
                    try
                    {
                        if ((File.GetAttributes(sub) & FileAttributes.ReparsePoint) != 0) continue;
                        SafeEnumerate(sub, pattern, acc);
                    }
                    catch { }
                }
            }
            catch { }
        }
    }
}
