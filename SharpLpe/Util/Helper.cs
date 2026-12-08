using System;
using System.Collections.Generic;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;

namespace SharpLpe.Util
{
    internal static class Helper
    {
        private static readonly HashSet<string> LowPrivSids = new HashSet<string>
        {
            "S-1-1-0", "S-1-5-32-545", "S-1-5-11", "S-1-5-4",
            "S-1-5-2", "S-1-5-20", "S-1-5-19", "S-1-5-32-546"
        };

        // True if a low-privileged principal (or the current non-admin user) can write to path.
        internal static bool IsWritableByLowPriv(string path, string currentSid, bool isAdmin)
        {
            try
            {
                path = Environment.ExpandEnvironmentVariables(path).Trim().Trim('"');
                if (Directory.Exists(path)) return IsDirWritable(path, currentSid, isAdmin);
                if (File.Exists(path)) return IsFileWritable(path, currentSid, isAdmin);

                // neither exists -> check nearest existing parent directory
                string dir = path;
                while (!string.IsNullOrEmpty(dir))
                {
                    string parent = Path.GetDirectoryName(dir);
                    if (parent == dir) break;
                    dir = parent;
                    if (Directory.Exists(dir)) return IsDirWritable(dir, currentSid, isAdmin);
                }
                return false;
            }
            catch { return false; }
        }

        private static bool IsFileWritable(string path, string currentSid, bool isAdmin)
        {
            FileSecurity fs = File.GetAccessControl(path);
            return RulesAllowWrite(fs.GetAccessRules(true, true, typeof(SecurityIdentifier)), currentSid, isAdmin, false);
        }

        private static bool IsDirWritable(string path, string currentSid, bool isAdmin)
        {
            DirectorySecurity ds = Directory.GetAccessControl(path);
            return RulesAllowWrite(ds.GetAccessRules(true, true, typeof(SecurityIdentifier)), currentSid, isAdmin, true);
        }

        private static bool RulesAllowWrite(AuthorizationRuleCollection rules, string currentSid, bool isAdmin, bool isDir)
        {
            foreach (FileSystemAccessRule r in rules)
            {
                if (r.AccessControlType != AccessControlType.Allow) continue;
                // "InheritOnly" ACEs apply to child objects, not this one.
                if ((r.PropagationFlags & PropagationFlags.InheritOnly) != 0) continue;
                FileSystemRights flags = r.FileSystemRights;
                // A file is replaceable if it can be overwritten (WriteData) or removed (Delete).
                // A directory is replaceable only if entries can be removed (Delete); "Add file"
                // alone (which Users holds on C:\ by default) lets you create, not replace.
                bool write = (flags & FileSystemRights.Delete) != 0
                          || (!isDir && (flags & FileSystemRights.WriteData) != 0);
                if (!write) continue;
                string sid;
                try { sid = r.IdentityReference.Translate(typeof(SecurityIdentifier)).Value; }
                catch { continue; }
                if (LowPrivSids.Contains(sid)) return true;
                if (!isAdmin && sid == currentSid) return true;
            }
            return false;
        }

        // Extract the executable path from a service ImagePath string.
        internal static string ExtractExePath(string imagePath)
        {
            if (string.IsNullOrEmpty(imagePath)) return null;
            string p = imagePath.Trim();
            if (p.StartsWith("\""))
            {
                int end = p.IndexOf('"', 1);
                if (end > 0) return p.Substring(1, end - 1);
                return p.Trim('"');
            }
            // unquoted: take up to first space, or whole if none
            int sp = p.IndexOf(' ');
            return sp > 0 ? p.Substring(0, sp) : p;
        }

        // Unquoted path with spaces in the directory portion (classic unquoted-path condition).
        internal static bool IsUnquotedWithSpace(string imagePath)
        {
            if (string.IsNullOrEmpty(imagePath)) return false;
            string p = imagePath.Trim();
            if (p.StartsWith("\"")) return false;                       // quoted -> safe
            if (p.StartsWith("\\SystemRoot\\", StringComparison.OrdinalIgnoreCase) ||
                p.StartsWith("\\??\\") ||
                p.StartsWith("system32\\", StringComparison.OrdinalIgnoreCase) ||
                p.StartsWith("\\Windows\\", StringComparison.OrdinalIgnoreCase)) return false;

            int lastSlash = p.LastIndexOf('\\');
            if (lastSlash < 0) return false;                            // no directory component
            string dir = p.Substring(0, lastSlash);
            if (dir.IndexOf(' ') < 0) return false;                     // no space in directory
            // must be a drive-letter path (C:\...) — anything else is not the classic vector
            return dir.Length >= 2 && char.IsLetter(dir[0]) && dir[1] == ':';
        }
    }
}
