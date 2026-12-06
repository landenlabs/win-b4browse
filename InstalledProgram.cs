// Copyright (c) 2026 LanDen Labs - Dennis Lang

using System;

namespace B4Browse
{
    /// <summary>One row of the Installed tab - a registered program.</summary>
    public sealed class InstalledProgram
    {
        public string Name = "";
        public string Version = "";
        public string Publisher = "";
        public string Description = "";
        public string InstallLocation = "";
        public string DisplayIcon = "";

        /// <summary>Best-effort path to the program's main executable (for scanning), or null.</summary>
        public string? ExePath;

        /// <summary>Install (or, as a fallback, exe last-modified) date; null if unknown.</summary>
        public DateTime? InstallDate;

        /// <summary>What the <see cref="InstallDate"/> most likely records: "New" (first install),
        /// "Updated" (an upgrade over an existing install), or "" when it can't be told. Heuristic -
        /// installers overwrite InstallDate on upgrade, so it compares that date against the
        /// creation time of the install folder (see SafetyChecks.ClassifyInstallKind).</summary>
        public string InstallKind = "";

        /// <summary>Creation time of the install folder (approximate first-install date), or null.</summary>
        public DateTime? FolderCreated;

        /// <summary>Sort key for date columns (MinValue when unknown so it sinks to the bottom).</summary>
        public DateTime SortDate;

        /// <summary>Days since <see cref="InstallDate"/>, or null if unknown.</summary>
        public int? DaysOld;

        /// <summary>Display string for the Installed column ("yyyy-MM-dd" or "—").</summary>
        public string InstalledText = "";

        /// <summary>Last time the program's executable was launched, from the PCA launch log
        /// (C:\Windows\appcompat\pca\PcaAppLaunchDic.txt); null when there is no match.</summary>
        public DateTime? LastRun;

        /// <summary>Sort key for the Last-run column (MinValue when unknown, so blanks sink).</summary>
        public DateTime LastRunSort;

        /// <summary>Display string for the Last-run column ("yyyy-MM-dd HH:mm"), or "" when no match.</summary>
        public string LastRunText = "";

        /// <summary>winget package source (winget / msstore / ...), or "" when unknown.</summary>
        public string Source = "";

        /// <summary>winget package Id (ellipsis stripped), or "" when not matched to a winget package.
        /// Used by the "Show winget info" action to query <c>winget show --id</c>.</summary>
        public string WingetId = "";

        /// <summary>Pending update version reported by winget's "Available" column, or "" if none.</summary>
        public string AvailableVersion = "";

        /// <summary>True when winget reports a newer version is available.</summary>
        public bool HasUpdate => AvailableVersion.Length > 0;

        /// <summary>True for rows that came only from winget (no registry entry, so no date/path).</summary>
        public bool FromWinget;
    }
}
