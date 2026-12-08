using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

namespace SharpLpe.Native
{
    internal static class Security
    {
        internal const uint SERVICE_CHANGE_CONFIG = 0x0002;
        internal const uint DELETE = 0x00010000;
        internal const uint WRITE_DAC = 0x00040000;
        internal const uint WRITE_OWNER = 0x00080000;
        internal const uint GENERIC_ALL = 0x10000000;
        internal const uint GENERIC_WRITE = 0x40000000;
        internal const uint DANGEROUS_MASK =
            SERVICE_CHANGE_CONFIG | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_ALL | GENERIC_WRITE;

        // Returns (privilege name, enabled) pairs for the current token.
        internal static List<KeyValuePair<string, bool>> GetTokenPrivileges()
        {
            var result = new List<KeyValuePair<string, bool>>();
            try
            {
                IntPtr hToken;
                if (!Win32.OpenProcessToken(Win32.GetCurrentProcess(), Win32.TOKEN_QUERY, out hToken))
                    return result;
                try
                {
                    uint needed;
                    Win32.GetTokenInformation(hToken, Win32.TokenPrivileges, IntPtr.Zero, 0, out needed);
                    if (needed == 0) return result;
                    IntPtr buf = Marshal.AllocHGlobal((int)needed);
                    try
                    {
                        uint retLen;
                        if (!Win32.GetTokenInformation(hToken, Win32.TokenPrivileges, buf, needed, out retLen))
                            return result;
                        uint count = (uint)Marshal.ReadInt32(buf);
                        int off = 4; // past PrivilegeCount
                        for (uint i = 0; i < count; i++)
                        {
                            LUID luid = (LUID)Marshal.PtrToStructure(IntPtr.Add(buf, off), typeof(LUID));
                            uint attrs = (uint)Marshal.ReadInt32(IntPtr.Add(buf, off + 8));
                            int nameLen = 0;
                            Win32.LookupPrivilegeName(null, ref luid, null, ref nameLen);
                            if (nameLen > 0)
                            {
                                StringBuilder sb = new StringBuilder(nameLen);
                                int len = nameLen;
                                if (Win32.LookupPrivilegeName(null, ref luid, sb, ref len))
                                    result.Add(new KeyValuePair<string, bool>(sb.ToString(), (attrs & Win32.SE_PRIVILEGE_ENABLED) != 0));
                            }
                            off += 12;
                        }
                    }
                    finally { Marshal.FreeHGlobal(buf); }
                }
                finally { Win32.CloseHandle(hToken); }
            }
            catch { }
            return result;
        }

        // Returns the integrity RID: 16384 system, 12288 high, 8192 medium, 4096 low, 0 untrusted.
        internal static int GetIntegrityRid()
        {
            try
            {
                IntPtr hToken;
                if (!Win32.OpenProcessToken(Win32.GetCurrentProcess(), Win32.TOKEN_QUERY, out hToken))
                    return -1;
                try
                {
                    uint needed;
                    Win32.GetTokenInformation(hToken, Win32.TokenIntegrityLevel, IntPtr.Zero, 0, out needed);
                    if (needed == 0) return -1;
                    IntPtr buf = Marshal.AllocHGlobal((int)needed);
                    try
                    {
                        uint retLen;
                        if (!Win32.GetTokenInformation(hToken, Win32.TokenIntegrityLevel, buf, needed, out retLen))
                            return -1;
                        TOKEN_MANDATORY_LABEL label = (TOKEN_MANDATORY_LABEL)Marshal.PtrToStructure(buf, typeof(TOKEN_MANDATORY_LABEL));
                        IntPtr sid = label.Label.Sid;
                        if (sid == IntPtr.Zero) return -1;
                        IntPtr countPtr = Win32.GetSidSubAuthorityCount(sid);
                        int count = Marshal.ReadByte(countPtr);
                        IntPtr last = Win32.GetSidSubAuthority(sid, (uint)(count - 1));
                        return Marshal.ReadInt32(last);
                    }
                    finally { Marshal.FreeHGlobal(buf); }
                }
                finally { Win32.CloseHandle(hToken); }
            }
            catch { return -1; }
        }

        // Returns the list of low-privileged SIDs that hold dangerous (write/change) rights on a service.
        internal static List<string> GetWeakServiceDacl(string serviceName)
        {
            var result = new List<string>();
            try
            {
                IntPtr scm = Win32.OpenSCManager(null, null, Win32.SC_MANAGER_CONNECT);
                if (scm == IntPtr.Zero) return result;
                try
                {
                    IntPtr svc = Win32.OpenService(scm, serviceName, Win32.READ_CONTROL);
                    if (svc == IntPtr.Zero) return result;
                    try
                    {
                        uint needed;
                        Win32.QueryServiceObjectSecurity(svc, Win32.DACL_SECURITY_INFORMATION, null, 0, out needed);
                        if (needed == 0) return result;
                        byte[] sd = new byte[needed];
                        if (!Win32.QueryServiceObjectSecurity(svc, Win32.DACL_SECURITY_INFORMATION, sd, needed, out needed))
                            return result;
                        IntPtr sdPtr = Marshal.AllocHGlobal(sd.Length);
                        try
                        {
                            Marshal.Copy(sd, 0, sdPtr, sd.Length);
                            bool present, defaulted;
                            IntPtr dacl;
                            if (!Win32.GetSecurityDescriptorDacl(sdPtr, out present, out dacl, out defaulted) || !present || dacl == IntPtr.Zero)
                                return result;
                            ACL_HEADER acl = (ACL_HEADER)Marshal.PtrToStructure(dacl, typeof(ACL_HEADER));
                            for (uint i = 0; i < acl.AceCount; i++)
                            {
                                IntPtr acePtr;
                                if (!Win32.GetAce(dacl, i, out acePtr) || acePtr == IntPtr.Zero) continue;
                                ACE_HEADER ace = (ACE_HEADER)Marshal.PtrToStructure(acePtr, typeof(ACE_HEADER));
                                if (ace.AceType != 0x00) continue; // ACCESS_ALLOWED_ACE_TYPE
                                uint mask = (uint)Marshal.ReadInt32(acePtr, 4);
                                if ((mask & DANGEROUS_MASK) == 0) continue;
                                IntPtr sidPtr = IntPtr.Add(acePtr, 8);
                                string sidStr;
                                if (!SidToString(sidPtr, out sidStr)) continue;
                                if (!IsLowPrivSid(sidStr)) continue;
                                if (!result.Contains(sidStr)) result.Add(sidStr);
                            }
                        }
                        finally { Marshal.FreeHGlobal(sdPtr); }
                    }
                    finally { Win32.CloseHandle(svc); }
                }
                finally { Win32.CloseHandle(scm); }
            }
            catch { }
            return result;
        }

        internal static bool SidToString(IntPtr sid, out string str)
        {
            str = null;
            try
            {
                IntPtr p;
                if (!Win32.ConvertSidToStringSid(sid, out p) || p == IntPtr.Zero) return false;
                str = Marshal.PtrToStringUni(p);
                Win32.LocalFree(p);
                return str != null;
            }
            catch { return false; }
        }

        internal static bool IsLowPrivSid(string sid)
        {
            return sid == "S-1-1-0" || sid == "S-1-5-32-545" || sid == "S-1-5-11" || sid == "S-1-5-4"
                || sid == "S-1-5-2" || sid == "S-1-5-20" || sid == "S-1-5-19" || sid == "S-1-5-32-546";
        }

        internal static string WellKnownName(string sid)
        {
            switch (sid)
            {
                case "S-1-1-0": return "Everyone";
                case "S-1-5-32-545": return "Users";
                case "S-1-5-11": return "Authenticated Users";
                case "S-1-5-4": return "Interactive";
                case "S-1-5-2": return "Network";
                case "S-1-5-20": return "Network Service";
                case "S-1-5-19": return "Local Service";
                case "S-1-5-32-546": return "Guests";
                default: return sid;
            }
        }
    }
}
