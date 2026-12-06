// Copyright (c) 2026 LanDen Labs - Dennis Lang

using System;
using System.Globalization;
using System.Linq;
using System.Text.Json;

namespace B4Browse
{
    /// <summary>
    /// Pending Windows updates: what the Windows Update Agent knows is applicable but not yet
    /// installed (to download, or downloaded and waiting to install), plus whether a restart is
    /// pending. Uses the agent's <b>offline</b> search (<c>IUpdateSearcher.Online = false</c>), which
    /// reads the result of Windows' own last update check - fast, no network traffic, no elevation.
    /// The last-check time is reported so a stale cache is visible.
    /// </summary>
    public static partial class SafetyChecks
    {
        private const string PendingUpdatesScript = @"
function D($d) { if ($d -and $d.Year -gt 1601) { $d.ToString('yyyy-MM-ddTHH:mm:ss') } else { $null } }
$r = [ordered]@{ updates = @(); lastSearch = $null; lastInstall = $null; reboot = $false; error = $null }
try {
  $au = New-Object -ComObject Microsoft.Update.AutoUpdate
  $r.lastSearch  = D $au.Results.LastSearchSuccessDate
  $r.lastInstall = D $au.Results.LastInstallationSuccessDate
} catch { }
try {
  $r.reboot = (New-Object -ComObject Microsoft.Update.SystemInfo).RebootRequired
} catch { }
if (-not $r.reboot) {
  $r.reboot = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or
              (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')
}
try {
  $s = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
  $s.Online = $false
  $res = $s.Search('IsInstalled=0 and IsHidden=0')
  $r.updates = @(foreach ($u in $res.Updates) {
    [ordered]@{
      title      = [string]$u.Title
      kb         = (@($u.KBArticleIDs) | Select-Object -First 1)
      severity   = [string]$u.MsrcSeverity
      categories = (@($u.Categories | ForEach-Object { $_.Name }) -join ', ')
      downloaded = [bool]$u.IsDownloaded
      driver     = ($u.Type -eq 2)
      size       = [int64]$u.MaxDownloadSize
      released   = D $u.LastDeploymentChangeTime
    }
  })
} catch { $r.error = $_.Exception.Message }
$r | ConvertTo-Json -Depth 4 -Compress
";

        /// <summary>Reads pending updates + restart state from the Windows Update Agent's cache.
        /// Never throws; a failure is reported in <see cref="PendingUpdateStatus.Error"/>.</summary>
        public static PendingUpdateStatus GetPendingUpdates()
        {
            var st = new PendingUpdateStatus();
            var root = RunPowerShellJson(PendingUpdatesScript, timeoutMs: 60000);
            if (root is not { ValueKind: JsonValueKind.Object } o)
            {
                st.Error = "Windows Update Agent could not be queried.";
                return st;
            }

            static string Str(JsonElement e, string name) =>
                e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";
            static DateTime? Date(JsonElement e, string name) =>
                DateTime.TryParse(Str(e, name), CultureInfo.InvariantCulture, DateTimeStyles.None, out var d) ? d : null;

            // WUA reports the last search / install times in UTC.
            st.LastSearch = Date(o, "lastSearch") is DateTime ls ? DateTime.SpecifyKind(ls, DateTimeKind.Utc).ToLocalTime() : null;
            st.LastInstall = Date(o, "lastInstall") is DateTime li ? DateTime.SpecifyKind(li, DateTimeKind.Utc).ToLocalTime() : null;
            st.RebootRequired = o.TryGetProperty("reboot", out var rb) && rb.ValueKind == JsonValueKind.True;
            string err = Str(o, "error");
            if (err.Length > 0) st.Error = err.Trim();

            if (o.TryGetProperty("updates", out var arr) && arr.ValueKind == JsonValueKind.Array)
            {
                foreach (var u in arr.EnumerateArray())
                {
                    string kb = Str(u, "kb");
                    st.Updates.Add(new PendingUpdate
                    {
                        Title = Str(u, "title"),
                        Kb = kb.Length > 0 ? "KB" + kb : "",
                        Severity = Str(u, "severity"),
                        Categories = Str(u, "categories"),
                        Downloaded = u.TryGetProperty("downloaded", out var dl) && dl.ValueKind == JsonValueKind.True,
                        Driver = u.TryGetProperty("driver", out var dr) && dr.ValueKind == JsonValueKind.True,
                        SizeBytes = u.TryGetProperty("size", out var sz) && sz.TryGetInt64(out long n) ? n : 0,
                        Released = Date(u, "released"),
                    });
                }
            }
            return st;
        }

        /// <summary>Headless producer: the summary plus one line per pending update.</summary>
        public static CheckGroup CheckPendingUpdates()
        {
            var st = GetPendingUpdates();
            var group = PendingUpdatesGroup(st);
            foreach (var u in st.Updates.Where(u => !u.Driver))
                group.Add(CheckStatus.Info, u.Kb.Length > 0 ? u.Kb : "Update",
                    $"{(u.Downloaded ? "downloaded, waiting to install" : "to download")}" +
                    (u.Severity.Length > 0 ? $"  [{u.Severity}]" : "") + "  -  " + u.Title);
            return group;
        }

        /// <summary>Header pane / report group summarising pending updates and restart state.</summary>
        public static CheckGroup PendingUpdatesGroup(PendingUpdateStatus st)
        {
            var group = new CheckGroup("Pending Windows updates");

            if (st.LastSearch is DateTime ls)
            {
                int age = Math.Max(0, (int)(DateTime.Now - ls).TotalDays);
                group.Add(age > 7 ? CheckStatus.Warn : CheckStatus.Info, "Last update check",
                    $"{ls:yyyy-MM-dd HH:mm}  ({(age == 0 ? "today" : $"{age} day(s) ago")})" +
                    (age > 7 ? " - stale; open Windows Update and Check for updates." : ""));
            }
            else
                group.Add(CheckStatus.Warn, "Last update check", "Unknown - Windows Update has no recorded check.");

            if (st.LastInstall is DateTime li)
                group.Add(CheckStatus.Info, "Last install", $"{li:yyyy-MM-dd HH:mm}");

            if (st.RebootRequired)
                group.Add(CheckStatus.Warn, "Restart required",
                    "Updates are installed but not active until Windows restarts.");

            if (st.Error != null && st.Updates.Count == 0)
            {
                group.Add(CheckStatus.Warn, "Pending updates", "Could not read: " + st.Error);
                return group;
            }

            // Software updates (cumulative / security / Defender / .NET ...) are the real pending
            // patches. Drivers are listed separately: the agent's cache holds every driver matching
            // this hardware - including older versions Windows won't offer - so they're "optional".
            var sw = st.Updates.Where(u => !u.Driver).ToList();
            int drivers = st.Updates.Count - sw.Count;
            int toInstall = sw.Count(u => u.Downloaded);
            int toGet = sw.Count - toInstall;
            int critical = sw.Count(u => u.Severity is "Critical" or "Important");
            if (sw.Count == 0)
                group.Add(CheckStatus.Pass, "Pending updates", "None - Windows is up to date as of the last check.");
            else
                group.Add(CheckStatus.Warn, "Pending updates",
                    $"{sw.Count} pending: {toGet} to download, {toInstall} downloaded and waiting to install" +
                    (critical > 0 ? $"; {critical} rated Critical/Important." : "."));
            if (drivers > 0)
                group.Add(CheckStatus.Info, "Optional drivers",
                    $"{drivers} driver update(s) match this hardware (Windows Update > Advanced options > Optional updates).");
            return group;
        }
    }
}
