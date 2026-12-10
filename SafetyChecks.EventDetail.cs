// Copyright (c) 2026 LanDen Labs - Dennis Lang

using System;
using System.Diagnostics.Eventing.Reader;
using System.Linq;
using System.Text;
using System.Xml.Linq;

namespace B4Browse
{
    /// <summary>
    /// Full details for one specific event-log record, fetched straight through the Windows Event
    /// Log API (<see cref="EventLogReader"/> = EvtQuery / EvtFormatMessage) by its unique
    /// EventRecordID. An event id (e.g. 507) is shared by every event of that type; the record id
    /// pins the exact row the user clicked.
    /// </summary>
    public static partial class SafetyChecks
    {
        /// <summary>Formatted text for the event with <paramref name="recordId"/> in
        /// <paramref name="logName"/>: the System header fields, the rendered message, the named
        /// EventData values and the raw XML. Never throws - an error is returned as text.</summary>
        public static string GetEventRecordDetails(string logName, long recordId)
        {
            try
            {
                var query = new EventLogQuery(logName, PathType.LogName, $"*[System[EventRecordID={recordId}]]");
                using var reader = new EventLogReader(query);
                using var rec = reader.ReadEvent();
                if (rec == null)
                    return $"Event record {recordId} was not found in the {logName} log (it may have been overwritten).";

                var sb = new StringBuilder();
                void Line(string label, object? value)
                {
                    string v = value?.ToString() ?? "";
                    if (v.Length > 0) sb.AppendLine($"{label,-12}{v}");
                }

                Line("Log:", rec.LogName);
                Line("Source:", rec.ProviderName);
                Line("Event ID:", rec.Id);
                Line("Level:", EvSafe(() => rec.LevelDisplayName) is { Length: > 0 } lvl ? lvl : rec.Level?.ToString());
                Line("Logged:", rec.TimeCreated?.ToString("yyyy-MM-dd HH:mm:ss.fff"));
                Line("Task:", EvSafe(() => rec.TaskDisplayName));
                Line("Opcode:", EvSafe(() => rec.OpcodeDisplayName));
                Line("Keywords:", EvSafe(() => string.Join(", ", rec.KeywordsDisplayNames ?? Enumerable.Empty<string>())));
                Line("User:", rec.UserId?.Value);
                Line("Computer:", rec.MachineName);
                Line("Process:", rec.ProcessId);
                Line("Thread:", rec.ThreadId);
                Line("Record ID:", rec.RecordId);

                string msg = EvSafe(() => rec.FormatDescription());
                sb.AppendLine();
                sb.AppendLine("---- Message " + new string('-', 60));
                sb.AppendLine(msg.Length > 0 ? msg.Trim() : "(no message text - the provider's message resource is unavailable)");

                string xml = rec.ToXml();
                var data = EventDataPairs(xml);
                if (data.Length > 0)
                {
                    sb.AppendLine();
                    sb.AppendLine("---- Event data " + new string('-', 57));
                    int w = Math.Min(40, data.Max(d => d.Name.Length) + 2);
                    foreach (var (name, value) in data)
                        sb.AppendLine((name + ":").PadRight(w) + value);
                }

                sb.AppendLine();
                sb.AppendLine("---- XML " + new string('-', 64));
                sb.AppendLine(PrettyXml(xml));
                return sb.ToString().Replace("\r\n", "\n").Replace("\n", "\r\n");
            }
            catch (UnauthorizedAccessException)
            {
                return $"Access denied reading the {logName} log (run as Administrator).";
            }
            catch (Exception ex)
            {
                return $"Could not read event record {recordId} from the {logName} log: {ex.Message}";
            }
        }

        private static string EvSafe(Func<string?> f)
        {
            try { return f() ?? ""; } catch { return ""; }
        }

        /// <summary>Name/value pairs from &lt;EventData&gt; (or &lt;UserData&gt;'s leaf elements).</summary>
        private static (string Name, string Value)[] EventDataPairs(string xml)
        {
            try
            {
                var doc = XDocument.Parse(xml);
                var root = doc.Root;
                if (root == null) return Array.Empty<(string, string)>();
                var ed = root.Elements().FirstOrDefault(e => e.Name.LocalName == "EventData");
                if (ed != null)
                    return ed.Elements()
                        .Select((d, i) => ((string?)d.Attribute("Name") ?? $"Data[{i}]", d.Value))
                        .ToArray();
                var ud = root.Elements().FirstOrDefault(e => e.Name.LocalName == "UserData");
                if (ud != null)
                    return ud.Descendants().Where(d => !d.HasElements)
                        .Select(d => (d.Name.LocalName, d.Value))
                        .ToArray();
            }
            catch { }
            return Array.Empty<(string, string)>();
        }

        private static string PrettyXml(string xml)
        {
            try { return XDocument.Parse(xml).ToString(); } catch { return xml; }
        }
    }
}
