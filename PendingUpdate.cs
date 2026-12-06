// Copyright (c) 2026 LanDen Labs - Dennis Lang

using System;
using System.Collections.Generic;

namespace B4Browse
{
    /// <summary>One applicable-but-not-installed update reported by the Windows Update Agent.</summary>
    public sealed class PendingUpdate
    {
        public string Title = "";
        public string Kb = "";              // "KB5012345" (first KB id), or "" for e.g. drivers / defs
        public string Severity = "";        // MSRC severity: Critical / Important / Moderate / Low, or ""
        public string Categories = "";
        public bool Downloaded;             // already downloaded, waiting to install
        public bool Driver;
        public long SizeBytes;
        public DateTime? Released;          // LastDeploymentChangeTime
    }

    /// <summary>The Windows Update Agent's view of pending work, read from its local cache.</summary>
    public sealed class PendingUpdateStatus
    {
        public List<PendingUpdate> Updates = new();
        public DateTime? LastSearch;        // local time of the last successful update check
        public DateTime? LastInstall;       // local time of the last successful install
        public bool RebootRequired;         // updates installed, waiting on a restart
        public string? Error;               // WUA unavailable / search failed
    }
}
