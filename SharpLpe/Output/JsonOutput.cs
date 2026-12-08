using System.Collections.Generic;
using System.Text;
using SharpLpe.Models;

namespace SharpLpe.Output
{
    internal static class JsonOutput
    {
        public static string Render(List<Finding> findings, CheckContext ctx)
        {
            var sb = new StringBuilder();
            sb.Append('{');
            sb.Append("\"host\":").Append(Quote(ctx.OsProductName + " " + ctx.OsBuild + "." + ctx.OsUbr)).Append(',');
            sb.Append("\"user\":").Append(Quote(ctx.UserName)).Append(',');
            sb.Append("\"integrity\":").Append(Quote(ctx.IntegrityLabel)).Append(',');
            sb.Append("\"isAdmin\":").Append(ctx.IsAdmin ? "true" : "false").Append(',');
            sb.Append("\"osFamily\":").Append(Quote(ctx.OsFamily)).Append(',');
            sb.Append("\"findings\":[");
            for (int i = 0; i < findings.Count; i++)
            {
                if (i > 0) sb.Append(',');
                sb.Append(RenderFinding(findings[i]));
            }
            sb.Append("]}");
            return sb.ToString();
        }

        private static string RenderFinding(Finding f)
        {
            var sb = new StringBuilder();
            sb.Append('{');
            sb.Append("\"id\":").Append(Quote(f.Id)).Append(',');
            sb.Append("\"category\":").Append(Quote(f.Category)).Append(',');
            sb.Append("\"title\":").Append(Quote(f.Title)).Append(',');
            sb.Append("\"severity\":").Append(Quote(f.Severity.ToString())).Append(',');
            sb.Append("\"status\":").Append(Quote(f.Status.ToString())).Append(',');
            sb.Append("\"detail\":").Append(Quote(f.Detail)).Append(',');
            sb.Append("\"exploitation\":").Append(Quote(f.Exploitation)).Append(',');
            sb.Append("\"reference\":").Append(Quote(f.Reference));
            sb.Append('}');
            return sb.ToString();
        }

        internal static string Quote(string s)
        {
            if (s == null) return "\"\"";
            var sb = new StringBuilder();
            sb.Append('"');
            foreach (char c in s)
            {
                switch (c)
                {
                    case '"': sb.Append("\\\""); break;
                    case '\\': sb.Append("\\\\"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\t': sb.Append("\\t"); break;
                    default:
                        if (c < 0x20) sb.Append("\\u").Append(((int)c).ToString("x4"));
                        else sb.Append(c);
                        break;
                }
            }
            sb.Append('"');
            return sb.ToString();
        }
    }
}
