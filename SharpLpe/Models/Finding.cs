using System;

namespace SharpLpe.Models
{
    public enum Severity
    {
        Info = 0,
        Low = 1,
        Medium = 2,
        High = 3
    }

    public enum FindingStatus
    {
        Confirmed = 0,
        RequiresElevation = 1,
        Failed = 2
    }

    public class Finding
    {
        public string Id;
        public string Category;
        public string Title;
        public Severity Severity;
        public FindingStatus Status;
        public string Detail;
        public string Exploitation;
        public string Reference;
    }
}
