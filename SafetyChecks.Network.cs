// Copyright (c) 2026 LanDen Labs - Dennis Lang

using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using System.Xml.Linq;

namespace B4Browse
{
    /// <summary>
    /// Deeper network probes: the *true* upstream DNS resolver behind the router,
    /// and identification of the connected router (make / model / firmware).
    /// </summary>
    public static partial class SafetyChecks
    {
        /// <summary>Runs every check in display order. Used by the headless report mode.</summary>
        public static List<CheckGroup> RunAll() => new()
        {
            CheckDnsServers(),
            CheckRouter(),
            CheckUpstreamResolver(),
            CheckDnsLookups(),
            CheckCrossResolver(),
            CheckHostsFile(),
            CheckEmailDns(),
            CheckProxy(),
            CheckTimeSync(),
            CheckWindowsSecurity(),
            CheckPromiscuousMode(),
        };

        // One shared client for the small best-effort HTTP calls (org/vendor/UPnP xml).
        private static readonly HttpClient Http = CreateHttp();

        private static HttpClient CreateHttp()
        {
            var c = new HttpClient { Timeout = TimeSpan.FromSeconds(6) };
            c.DefaultRequestHeaders.UserAgent.ParseAdd("B4Browse/1.0");
            return c;
        }

        // ----------------------------------------------------------------- //
        // 11. Network sniffers / promiscuous-mode adapters
        // ----------------------------------------------------------------- //
        /// <summary>
        /// Detects local packet capture ("sniffing"). A sniffer such as
        /// Wireshark/pcap puts the NIC into <b>promiscuous mode</b> so it receives
        /// every frame on the segment, not just frames addressed to this PC.
        /// Three independent signals are reported:
        ///   1. Any adapter whose NDIS packet filter has the PROMISCUOUS bit set
        ///      (MSNdis_CurrentPacketFilter, bit 0x20) - the defining trait of a
        ///      live capture, flagged FAIL.
        ///   2. Installed capture drivers/services (Npcap, WinPcap, the built-in
        ///      pktmon) - the plumbing a sniffer needs; a RUNNING one is a WARN.
        ///   3. Running capture tools (Wireshark, dumpcap, tshark, tcpdump, ...).
        /// </summary>
        public static CheckGroup CheckPromiscuousMode()
        {
            var group = new CheckGroup("11. Network Sniffers / Promiscuous Mode");

            var root = QueryPromiscuousState();
            if (root == null)
            {
                group.Add(CheckStatus.Warn, "Sniffer detection",
                    "Could not query NDIS packet filters / capture drivers via PowerShell.");
                return group;
            }
            var r = root.Value;

            // --- 1. Adapters in promiscuous mode (the definitive signal) ---
            int promiscCount = 0, adapterCount = 0;
            foreach (var a in AsArray(r, "Adapters"))
            {
                if (a.ValueKind != JsonValueKind.Object) continue;
                adapterCount++;
                if (!(a.TryGetProperty("Promiscuous", out var p) && p.ValueKind == JsonValueKind.True))
                    continue;

                promiscCount++;
                string name = a.TryGetProperty("Name", out var n) ? (n.GetString() ?? "?") : "?";
                long filter = a.TryGetProperty("Filter", out var f) && f.TryGetInt64(out var fv) ? fv : 0;
                group.Add(CheckStatus.Fail, $"Promiscuous adapter: {name}",
                    $"NDIS packet filter 0x{filter:X} has the PROMISCUOUS bit (0x20) set - this NIC is " +
                    "capturing all traffic on the segment, not just its own. Likely a running sniffer.");
            }
            if (promiscCount == 0)
                group.Add(adapterCount > 0 ? CheckStatus.Pass : CheckStatus.Info, "Promiscuous mode",
                    adapterCount > 0
                        ? $"No adapter is in promiscuous mode ({adapterCount} adapter(s) checked)."
                        : "No NDIS packet-filter data returned (MSNdis_CurrentPacketFilter unavailable).");

            // --- 2. Installed packet-capture drivers / services ---
            int driverCount = 0;
            foreach (var d in AsArray(r, "CaptureDrivers"))
            {
                if (d.ValueKind != JsonValueKind.Object) continue;
                driverCount++;
                string name = d.TryGetProperty("Name", out var n) ? (n.GetString() ?? "?") : "?";
                string disp = d.TryGetProperty("Display", out var ds) ? (ds.GetString() ?? "") : "";
                string state = d.TryGetProperty("State", out var st) ? (st.GetString() ?? "") : "";
                bool running = state.Equals("Running", StringComparison.OrdinalIgnoreCase);
                string label = disp.Length > 0 ? $"{disp}  ({name})" : name;

                // PktMon is a built-in Windows component (cannot be uninstalled). A loaded
                // driver is NOT the same as an active capture, so don't over-alarm: report it
                // as Info, with the CLI steps to confirm/stop a session and to disable the driver.
                bool builtinPktMon = name.Contains("pktmon", StringComparison.OrdinalIgnoreCase);
                if (builtinPktMon)
                {
                    // Built-in component: a loaded driver is not the same as an active capture,
                    // and it is present by default on most Windows installs - report as Info so
                    // it does not flag the whole scan, but explain how to verify / stop / disable.
                    group.Add(CheckStatus.Info,
                        $"Capture driver: {label}",
                        $"Built-in Windows Packet Monitor (State={state}). " +
                        "It only captures while a session is active - it is NOT removable (OS component). " +
                        "Confirm with elevated 'pktmon status'; stop any capture with 'pktmon stop'. " +
                        "To stop the driver loading: elevated 'sc.exe config PktMon start= disabled', then reboot.");
                }
                else
                {
                    group.Add(running ? CheckStatus.Warn : CheckStatus.Info,
                        $"Capture driver: {label}",
                        (running ? $"Installed and RUNNING (State={state}) - sniffing is possible right now. "
                                 : $"Installed (State={state}). ") +
                        "If unexpected, uninstall the owning tool (e.g. Npcap / Wireshark) from Settings > Apps, " +
                        "or stop/disable its service.");
                }
            }
            if (driverCount == 0)
                group.Add(CheckStatus.Pass, "Packet-capture drivers",
                    "No Npcap / WinPcap / pktmon capture driver detected.");

            // --- 3. Running capture tools ---
            foreach (var pr in AsArray(r, "SnifferProcesses"))
            {
                string pname = pr.ValueKind == JsonValueKind.String ? (pr.GetString() ?? "") : "";
                if (pname.Length == 0) continue;
                group.Add(CheckStatus.Warn, $"Capture tool running: {pname}",
                    "A known packet-capture / sniffing tool is currently running.");
            }

            return group;
        }

        // ----------------------------------------------------------------- //
        // 12. Network adapters (compact table)
        // ----------------------------------------------------------------- //
        private sealed class AdapterRowInfo
        {
            public string Name = "?";
            public string State = "?";
            public bool V4;
            public bool V6;
            public string Notes = "";
        }

        /// <summary>
        /// Lists network adapters as a compact table: Adapter | Enabled | IPv4 | IPv6 | Notes.
        /// IPv4 / IPv6 reflect the protocol binding on the adapter; Notes lists the
        /// *non-standard* enabled bindings (packet-capture filters, Zscaler, VPN, virtual
        /// switch, ...) - the routine standard items (TCP/IP, QoS, WFP native, MS networking)
        /// are intentionally omitted. All rows are Info so the section never alters severity.
        /// </summary>
        public static CheckGroup CheckNetworkAdapters()
        {
            var group = new CheckGroup("12. Network Adapters");

            var rows = new List<AdapterRowInfo>();
            var root = QueryAdapters();
            if (root != null)
            {
                IEnumerable<JsonElement> items = root.Value.ValueKind == JsonValueKind.Array
                    ? root.Value.EnumerateArray()
                    : new[] { root.Value };

                foreach (var a in items)
                {
                    if (a.ValueKind != JsonValueKind.Object) continue;
                    var notes = new List<string>();
                    if (a.TryGetProperty("Notes", out var nt) && nt.ValueKind == JsonValueKind.Array)
                        foreach (var e in nt.EnumerateArray())
                            if (e.ValueKind == JsonValueKind.String)
                            {
                                string? v = e.GetString();
                                if (!string.IsNullOrWhiteSpace(v)) notes.Add(v!);
                            }

                    rows.Add(new AdapterRowInfo
                    {
                        Name = a.TryGetProperty("Name", out var n) ? (n.GetString() ?? "?") : "?",
                        State = ShortAdapterState(a.TryGetProperty("Status", out var s) ? (s.GetString() ?? "") : ""),
                        V4 = a.TryGetProperty("IPv4", out var p4) && p4.ValueKind == JsonValueKind.True,
                        V6 = a.TryGetProperty("IPv6", out var p6) && p6.ValueKind == JsonValueKind.True,
                        Notes = string.Join(", ", notes),
                    });
                }
            }

            // Fallback: if the PowerShell binding probe is unavailable, enumerate in-process
            // (no Notes, but still shows each adapter's state and IPv4/IPv6 support).
            if (rows.Count == 0) AddAdaptersFallback(rows);

            if (rows.Count == 0)
            {
                group.Add(CheckStatus.Info, "Network adapters", "No adapters enumerated.");
                return group;
            }

            int up = rows.Count(r => r.State == "up");
            group.Add(CheckStatus.Info, $"Network adapters: {rows.Count} ({up} up)",
                "Enabled = adapter state; IPv4/IPv6 = protocol bound; Notes = non-standard bindings " +
                "(capture/filter/VPN/virtual). QoS and WFP-native layers omitted.");

            group.AddRow(CheckStatus.Info, AdapterRow("Adapter", "Enabled", "IPv4", "IPv6", "Notes"));
            group.AddRow(CheckStatus.Info, AdapterRow(new string('-', 24), "-------", "----", "----", "------------"));
            foreach (var r in rows
                .OrderByDescending(r => r.State == "up")
                .ThenBy(r => r.Name, StringComparer.OrdinalIgnoreCase))
            {
                group.AddRow(CheckStatus.Info,
                    AdapterRow(r.Name, r.State, r.V4 ? "on" : "off", r.V6 ? "on" : "off", r.Notes));
            }

            return group;
        }

        /// <summary>Fixed-width row for the adapter table; Notes (last) is left unbounded.</summary>
        private static string AdapterRow(string adapter, string enabled, string v4, string v6, string notes)
            => $"  {Trunc(adapter, 24),-24} {Trunc(enabled, 8),-8} {Trunc(v4, 4),-4} {Trunc(v6, 4),-4} {notes}";

        private static string ShortAdapterState(string status) => status.Trim().ToLowerInvariant() switch
        {
            "up" => "up",
            "disconnected" => "down",
            "disabled" => "disabled",
            "not present" => "absent",
            "" => "?",
            var other => other,
        };

        private static void AddAdaptersFallback(List<AdapterRowInfo> rows)
        {
            try
            {
                foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    bool v4 = false, v6 = false;
                    try { v4 = nic.Supports(NetworkInterfaceComponent.IPv4); } catch { }
                    try { v6 = nic.Supports(NetworkInterfaceComponent.IPv6); } catch { }
                    rows.Add(new AdapterRowInfo
                    {
                        Name = nic.Name,
                        State = nic.OperationalStatus == OperationalStatus.Up ? "up" : "down",
                        V4 = v4,
                        V6 = v6,
                        Notes = "",
                    });
                }
            }
            catch { /* leave rows empty -> caller reports "No adapters enumerated." */ }
        }

        /// <summary>
        /// PowerShell probe returning one object per (visible) adapter:
        /// { Name, Desc, Status, IPv4, IPv6, Notes[] }. IPv4/IPv6 come from the ms_tcpip /
        /// ms_tcpip6 bindings; Notes are the other ENABLED bindings minus a skip-list of
        /// routine standard components (TCP/IP, QoS, WFP-native, MS file/printer/client,
        /// topology). Best-effort; returns null if Get-NetAdapter* is unavailable.
        /// </summary>
        private static JsonElement? QueryAdapters()
        {
            const string script = @"
$ErrorActionPreference='SilentlyContinue'
# Routine components to omit from Notes (by ComponentID). ms_ndiscap (packet capture) is
# deliberately NOT skipped so capture plumbing shows up.
$skip = @('ms_tcpip','ms_tcpip6','ms_pacer','ms_wfplwf_native','ms_wfplwf_upper',
          'ms_server','ms_msclient','ms_netbt','ms_lldp','ms_rspndr','ms_lltdio','ms_implat')

$bind=@{}
try {
  foreach($b in (Get-NetAdapterBinding -AllBindings)){
    $k=[string]$b.Name
    if(-not $bind.ContainsKey($k)){ $bind[$k]=New-Object System.Collections.ArrayList }
    [void]$bind[$k].Add(@{ id=[string]$b.ComponentID; disp=[string]$b.DisplayName; en=[bool]$b.Enabled })
  }
} catch {}

$out=@()
try {
  foreach($a in (Get-NetAdapter)){
    $name=[string]$a.Name
    $ip4=$false; $ip6=$false; $notes=@()
    if($bind.ContainsKey($name)){
      foreach($c in $bind[$name]){
        if($c.id -eq 'ms_tcpip'){ $ip4=$c.en; continue }
        if($c.id -eq 'ms_tcpip6'){ $ip6=$c.en; continue }
        if($c.en -and ($skip -notcontains $c.id)){ $notes += $c.disp }
      }
    }
    $out += [ordered]@{
      Name=$name
      Desc=[string]$a.InterfaceDescription
      Status=[string]$a.Status
      IPv4=[bool]$ip4
      IPv6=[bool]$ip6
      Notes=@($notes)
    }
  }
} catch {}
$out | ConvertTo-Json -Compress -Depth 5
";
            return RunPowerShellJson(script);
        }

        /// <summary>
        /// One-shot PowerShell probe returning { Adapters[], CaptureDrivers[], SnifferProcesses[] }.
        /// All three blocks are best-effort and individually wrapped so a single
        /// unavailable namespace/cmdlet never blanks the others.
        /// </summary>
        private static JsonElement? QueryPromiscuousState()
        {
            const string script = @"
$ErrorActionPreference='SilentlyContinue'
$r=[ordered]@{}

# NDIS current packet filter per adapter; PROMISCUOUS = bit 0x20.
$ad=@()
try {
  foreach($f in (Get-CimInstance -Namespace root/WMI -ClassName MSNdis_CurrentPacketFilter)){
    $flt=[int64]$f.NdisCurrentPacketFilter
    $ad += [ordered]@{
      Name=[string]$f.InstanceName
      Filter=$flt
      Promiscuous=[bool](($flt -band 0x20) -ne 0)
    }
  }
} catch {}
$r.Adapters=@($ad)

# Installed capture drivers/services: Npcap, WinPcap (npf), Microsoft pktmon.
$dv=@()
try {
  foreach($d in (Get-CimInstance Win32_SystemDriver | Where-Object { $_.Name -match '(?i)npcap|^npf$|winpcap|pktmon' })){
    $dv += [ordered]@{ Name=[string]$d.Name; Display=[string]$d.DisplayName; State=[string]$d.State }
  }
} catch {}
$r.CaptureDrivers=@($dv)

# Running capture tools.
$pr=@()
try {
  foreach($p in (Get-Process | Where-Object { $_.Name -match '(?i)wireshark|dumpcap|tshark|tcpdump|windump|netmon|ettercap|rawcap' })){
    $pr += [string]$p.Name
  }
} catch {}
$r.SnifferProcesses=@($pr | Select-Object -Unique)

$r | ConvertTo-Json -Compress -Depth 5
";
            return RunPowerShellJson(script);
        }

        /// <summary>
        /// Enumerates a JSON property that PowerShell's ConvertTo-Json may emit as an
        /// array, or (for a single item) as a bare object/string. Yields nothing when
        /// the property is absent or null.
        /// </summary>
        private static IEnumerable<JsonElement> AsArray(JsonElement parent, string prop)
        {
            if (!parent.TryGetProperty(prop, out var el)) yield break;
            if (el.ValueKind == JsonValueKind.Array)
            {
                foreach (var e in el.EnumerateArray()) yield return e;
            }
            else if (el.ValueKind is JsonValueKind.Object or JsonValueKind.String)
            {
                yield return el;
            }
        }

        // ----------------------------------------------------------------- //
        // 2. Connected router (make / model / firmware)
        // ----------------------------------------------------------------- //
        public static CheckGroup CheckRouter()
        {
            var group = new CheckGroup("2. Connected Router");

            IPAddress? gw = GetDefaultGatewayV4();
            if (gw == null)
            {
                group.Add(CheckStatus.Warn, "Default gateway", "No IPv4 default gateway found.");
                return group;
            }
            group.Add(CheckStatus.Info, "Default gateway", gw.ToString());

            // --- Layer-2: MAC address of the gateway + OUI vendor ---
            byte[]? mac = GetMacViaArp(gw);
            if (mac != null && mac.Length == 6 && mac.Any(b => b != 0))
            {
                string macStr = string.Join("-", mac.Select(b => b.ToString("X2")));
                string oui = $"{mac[0]:X2}-{mac[1]:X2}-{mac[2]:X2}";
                string vendor = LookupOuiVendor(oui);
                group.Add(CheckStatus.Pass, "Gateway MAC",
                    vendor.Length > 0 ? $"{macStr}   (OUI {oui} = {vendor})"
                                      : $"{macStr}   (OUI {oui})");
            }
            else
            {
                group.Add(CheckStatus.Info, "Gateway MAC",
                    "Could not read (gateway may be off the local segment).");
            }

            // --- Wi-Fi association: which network (SSID) and which access point (BSSID) ---
            // With a mesh (several nodes broadcasting one SSID) the SSID alone can't tell you
            // which node you're on - the BSSID (the AP's MAC) does, and the signal/channel
            // help confirm it. Shown only when a wireless interface is actually connected.
            foreach (var w in QueryWlanInterfaces())
            {
                if (w.Ssid.Length == 0 && w.Bssid.Length == 0) continue;

                string ssid = w.Ssid.Length > 0 ? $"\"{w.Ssid}\"" : "(hidden SSID)";
                if (w.Interface.Length > 0) ssid += $"   on {w.Interface}";
                group.Add(CheckStatus.Info, "Wi-Fi network (SSID)", ssid);

                if (w.Bssid.Length > 0)
                {
                    var extra = new List<string>();
                    if (w.Radio.Length > 0) extra.Add(w.Radio);
                    if (w.Band.Length > 0) extra.Add(w.Band);
                    if (w.Channel.Length > 0) extra.Add($"ch {w.Channel}");
                    if (w.Signal.Length > 0) extra.Add($"signal {w.Signal}");

                    string oui = OuiFromMac(w.Bssid);
                    string vendor = oui.Length > 0 ? LookupOuiVendor(oui) : "";

                    string line = w.Bssid.ToUpperInvariant();
                    if (vendor.Length > 0) line += $"   ({vendor})";
                    if (extra.Count > 0) line += "   - " + string.Join(", ", extra);
                    group.Add(CheckStatus.Info, "Wi-Fi access point (BSSID)", line);

                    // Wi-Fi 6E/7 APs broadcast the same network on several bands from one box;
                    // Windows lists those sibling radios. Same physical AP, so informational only.
                    if (w.Colocated.Count > 0)
                        group.Add(CheckStatus.Info, "Wi-Fi same-AP radios", string.Join(";  ", w.Colocated));
                }
            }

            // --- UPnP / SSDP: the richest source of make/model/firmware ---
            var dev = DiscoverUpnpRouter(gw);
            if (dev != null)
            {
                string model = string.Join(" ", new[] { dev.Manufacturer, dev.ModelName }
                                   .Where(s => !string.IsNullOrWhiteSpace(s)));
                if (!string.IsNullOrWhiteSpace(dev.ModelNumber)) model += $"  (v{dev.ModelNumber})";
                if (model.Trim().Length > 0)
                    group.Add(CheckStatus.Pass, "Router (via UPnP)", model.Trim());

                if (!string.IsNullOrWhiteSpace(dev.FriendlyName))
                    group.Add(CheckStatus.Info, "Device name", dev.FriendlyName!);
                if (!string.IsNullOrWhiteSpace(dev.ModelDescription) &&
                    !string.Equals(dev.ModelDescription, dev.ModelName, StringComparison.OrdinalIgnoreCase))
                    group.Add(CheckStatus.Info, "Model description", dev.ModelDescription!);
                if (!string.IsNullOrWhiteSpace(dev.Server))
                    group.Add(CheckStatus.Info, "UPnP server banner", dev.Server!);
            }
            else
            {
                group.Add(CheckStatus.Info, "UPnP/SSDP",
                    "Router offered no UPnP description (UPnP/IGD likely disabled). " +
                    "Exact model/firmware can't be read without signing in.");
            }

            return group;
        }

        // ----------------------------------------------------------------- //
        // 3. Actual upstream DNS resolver (the "true DNS" behind the router)
        // ----------------------------------------------------------------- //
        public static CheckGroup CheckUpstreamResolver()
        {
            if (!OutboundDnsReachable())
                return SkippedDns("3. Actual Upstream DNS Resolver", "upstream-resolver detection");

            var group = new CheckGroup("3. Actual Upstream DNS Resolver");

            IPAddress? configured = GetPrimaryDns();
            if (configured != null)
                group.Add(CheckStatus.Info, "Configured resolver",
                    $"{configured}  (the address this PC sends queries to).");

            // The router forwards our query; the authoritative "whoami" server
            // answers with the public IP of whatever resolver actually reached it.
            IPAddress? egress = null;
            try
            {
                var who = ResolveHost("whoami.akamai.net");
                egress = who.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork)
                         ?? who.FirstOrDefault();
            }
            catch { /* fall back to Google below */ }

            // Google cross-check (also reveals EDNS Client Subnet leakage).
            string? googleSeen = null;
            bool ecs = false;
            try
            {
                var txt = ResolveTxt("o-o.myaddr.l.google.com");
                googleSeen = txt.FirstOrDefault(s => IPAddress.TryParse(s, out _));
                ecs = txt.Any(s => s.Contains("edns0-client-subnet", StringComparison.OrdinalIgnoreCase));
            }
            catch { /* best-effort */ }

            if (egress == null && googleSeen != null)
                IPAddress.TryParse(googleSeen, out egress);

            if (egress == null)
            {
                group.Add(CheckStatus.Warn, "Upstream resolver",
                    "Could not determine the true upstream resolver (whoami queries failed " +
                    "- they may be blocked, or Chrome/OS DoH is in use).");
                AddChromeDohNote(group);
                return group;
            }

            string ptr = ResolveHostNameOrEmpty(egress);

            string detail = egress.ToString();
            if (!string.IsNullOrEmpty(ptr)) detail += $"   ({ptr})";
            group.Add(CheckStatus.Pass, "True recursive resolver", detail);

            string org = LookupIpOrg(egress.ToString());
            if (org.Length > 0)
                group.Add(CheckStatus.Info, "Resolver operator", org);

            // Interpret what we found relative to the configured resolver.
            string known = KnownResolverName(egress, ptr, org);
            string meaning;
            if (configured != null && IsPrivate(configured))
            {
                meaning = known.Length > 0
                    ? $"Your router forwards DNS to {known} - that performs the real lookups."
                    : "Your router forwards DNS to the operator above (typically your ISP); " +
                      "it is NOT resolving locally.";
            }
            else if (configured != null && configured.Equals(egress))
            {
                meaning = "You query this public resolver directly (no router forwarding).";
            }
            else
            {
                meaning = known.Length > 0
                    ? $"Queries ultimately egress via {known}."
                    : "Queries ultimately egress via the operator shown above.";
            }
            group.Add(CheckStatus.Info, "What this means", meaning);

            if (googleSeen != null && !string.Equals(googleSeen, egress.ToString()))
                group.Add(CheckStatus.Info, "Google cross-check",
                    $"Google's resolver-id reported {googleSeen} (load-balanced resolver pool).");

            if (ecs)
                group.Add(CheckStatus.Warn, "EDNS Client Subnet",
                    "Your network prefix is forwarded to authoritative servers (reduces DNS privacy).");

            AddChromeDohNote(group);
            return group;
        }

        /// <summary>
        /// Chrome can use its own encrypted DNS (DoH), which bypasses the OS
        /// resolver entirely - so the resolver detected above may not be what
        /// the browser uses. Report Chrome's policy-configured DoH mode.
        /// </summary>
        private static void AddChromeDohNote(CheckGroup group)
        {
            string mode = ReadHklmString(@"SOFTWARE\Policies\Google\Chrome", "DnsOverHttpsMode");
            string templates = ReadHklmString(@"SOFTWARE\Policies\Google\Chrome", "DnsOverHttpsTemplates");

            switch (mode.ToLowerInvariant())
            {
                case "secure":
                    group.Add(CheckStatus.Warn, "Chrome Secure DNS (DoH)",
                        $"Forced ON by policy ({templates}). Chrome BYPASSES the resolver above.");
                    break;
                case "off":
                    group.Add(CheckStatus.Info, "Chrome Secure DNS (DoH)",
                        "Disabled by policy - Chrome uses the system resolver shown above.");
                    break;
                case "automatic":
                    group.Add(CheckStatus.Info, "Chrome Secure DNS (DoH)",
                        "Policy = automatic - Chrome may upgrade to DoH if the resolver supports it.");
                    break;
                default:
                    group.Add(CheckStatus.Info, "Chrome Secure DNS (DoH)",
                        "Not set by policy. Chrome default may use DoH (Settings > Privacy > Use secure DNS), " +
                        "which can bypass the resolver above.");
                    break;
            }
        }

        // ----------------------------------------------------------------- //
        // 5. Cross-resolver DNS comparison
        // ----------------------------------------------------------------- //
        private static readonly (string Name, string Ip)[] ReferenceResolvers =
        {
            ("Cloudflare", "1.1.1.1"),
            ("Quad9",      "9.9.9.9"),
            ("Google",     "8.8.8.8"),
        };

        public static CheckGroup CheckCrossResolver() => CheckCrossResolver(null);

        /// <summary>
        /// Cross-resolver DNS comparison. <paramref name="extraDomain"/> optionally adds one
        /// user-supplied domain to the fixed <see cref="TestHosts"/> set for this run only - used
        /// by the "Check my domain" link in the Safety Scan view. Must look like a real DNS name
        /// (<see cref="Uri.CheckHostName"/>) or it is silently ignored rather than sent to the
        /// PowerShell probe.
        /// </summary>
        public static CheckGroup CheckCrossResolver(string? extraDomain)
        {
            if (!OutboundDnsReachable())
                return SkippedDns("5. Cross-Resolver DNS Comparison", "the cross-resolver comparison");

            var group = new CheckGroup("5. Cross-Resolver DNS Comparison");

            bool wantV6 = IsIPv6Enabled();

            string[] domains = TestHosts;
            string? addedDomain = null;
            if (!string.IsNullOrWhiteSpace(extraDomain))
            {
                string d = extraDomain.Trim().TrimEnd('.').ToLowerInvariant();
                if (IsValidDomainInput(d) && !TestHosts.Contains(d, StringComparer.OrdinalIgnoreCase))
                {
                    domains = TestHosts.Append(d).ToArray();
                    addedDomain = d;
                }
            }

            // Query the three public resolvers in parallel (one process each), each
            // resolving the whole domain set. Reuses Resolve-DnsName -Server (no NuGet).
            var tasks = ReferenceResolvers
                .Select(s => Task.Run(() => (s.Ip, Data: QueryServerAll(s.Ip, wantV6, domains))))
                .ToArray();
            Task.WaitAll(tasks);

            var byServer = new Dictionary<string, Dictionary<string, (List<IPAddress> A, List<IPAddress> Aaaa)>>();
            foreach (var t in tasks) byServer[t.Result.Ip] = t.Result.Data;

            group.Add(CheckStatus.Info, "Reference resolvers",
                "Cloudflare 1.1.1.1, Quad9 9.9.9.9, Google 8.8.8.8  (queried in parallel).");
            group.Add(CheckStatus.Info, "How to read",
                "Cells show how each resolver's answer compares to Local: identical / /24 / /16 / no match / fail. " +
                "Valid = PASS when Local matches a reference; cdn = references disagree among themselves (CDN); " +
                "geo = references agree but Local is a different, still-public edge (normal behind a CDN or corporate " +
                "proxy); FAIL = Local returned a private/bogon address for a public site.");
            if (addedDomain != null)
                group.Add(CheckStatus.Info, "User domain added", $"{addedDomain} (checked alongside the fixed reference set).");
            else if (!string.IsNullOrWhiteSpace(extraDomain))
                group.Add(CheckStatus.Warn, "User domain ignored", $"\"{extraDomain}\" does not look like a valid domain name.");

            BuildComparisonTable(group, byServer, AddressFamily.InterNetwork,
                "IPv4 (A records  -  prefix tiers /24, /16)", 24, 16, domains);

            if (wantV6)
                BuildComparisonTable(group, byServer, AddressFamily.InterNetworkV6,
                    "IPv6 (AAAA records  -  prefix tiers /64, /48)", 64, 48, domains);
            else
                group.Add(CheckStatus.Info, "IPv6",
                    "No global IPv6 connectivity detected - IPv6 comparison skipped.");

            return group;
        }

        /// <summary>True if <paramref name="domain"/> parses as a plain DNS hostname - rejects
        /// IP addresses, empty/whitespace, and anything with characters that would break out of
        /// the quoted PowerShell literal built in <see cref="QueryServerAll"/>.</summary>
        private static bool IsValidDomainInput(string domain) =>
            !string.IsNullOrWhiteSpace(domain) &&
            domain.Length <= 253 &&
            Uri.CheckHostName(domain) == UriHostNameType.Dns;

        private static void BuildComparisonTable(
            CheckGroup group,
            Dictionary<string, Dictionary<string, (List<IPAddress> A, List<IPAddress> Aaaa)>> byServer,
            AddressFamily family, string label, int bits1, int bits2, string[] domains)
        {
            string tier1 = "/" + bits1;
            string tier2 = "/" + bits2;
            var failed = new List<string>();
            var unreachable = new List<string>();

            group.AddRow(CheckStatus.Info, "");
            group.AddRow(CheckStatus.Info, label);
            group.AddRow(CheckStatus.Info,
                Row("Valid", "Domain", "Local", ReferenceResolvers[0].Name,
                    ReferenceResolvers[1].Name, ReferenceResolvers[2].Name));
            group.AddRow(CheckStatus.Info,
                Row("-----", "------------------", "-------", "----------", "----------", "----------"));

            foreach (var domain in domains)
            {
                List<IPAddress> local = LocalLookup(domain, family);

                var cells = new string[3];
                var refLists = new List<IPAddress>[3];
                int matched = 0, refFails = 0;
                for (int i = 0; i < ReferenceResolvers.Length; i++)
                {
                    var data = byServer[ReferenceResolvers[i].Ip];
                    List<IPAddress> refIps = data.TryGetValue(domain, out var v)
                        ? (family == AddressFamily.InterNetwork ? v.A : v.Aaaa)
                        : new List<IPAddress>();
                    refLists[i] = refIps;

                    (string text, int rank) = MatchTier(local, refIps, bits1, bits2, tier1, tier2);
                    cells[i] = text;
                    if (rank >= 1) matched++;
                    if (refIps.Count == 0) refFails++;
                }

                // Do the reference resolvers even agree with EACH OTHER? A CDN / anycast host
                // (e.g. www.microsoft.com on Akamai / Azure Front Door) is steered to a
                // different network per resolver, so they don't - and a Local mismatch is then
                // expected, not a hijack. A genuine hijack shows the references agreeing while
                // Local is the odd one out. So only FAIL when the references agree.
                bool refsAgree = ReferencesAgree(refLists, bits2);

                CheckStatus status;
                string valid;
                if (local.Count == 0) { status = CheckStatus.Info; valid = "n/a"; }
                else if (refFails == 3) { status = CheckStatus.Warn; valid = "WARN"; }
                else if (matched >= 1) { status = CheckStatus.Pass; valid = "PASS"; }
                else if (LocalHasNonPublic(local)) { status = CheckStatus.Fail; valid = "FAIL"; }   // private/bogon = captive portal / pharming
                else if (!refsAgree) { status = CheckStatus.Info; valid = "cdn"; }                   // references disagree -> CDN
                else { status = CheckStatus.Info; valid = "geo"; }                                   // references agree, Local is a different public edge (CDN / corporate proxy)

                string localCell = local.Count == 0 ? "none" : $"{local.Count} ip";
                group.AddRow(status, Row(valid, domain, localCell, cells[0], cells[1], cells[2]));

                if (status == CheckStatus.Fail) failed.Add(domain);
                else if (status == CheckStatus.Warn) unreachable.Add(domain);
            }

            string fam = family == AddressFamily.InterNetwork ? "IPv4" : "IPv6";
            if (failed.Count == 0 && unreachable.Count == 0)
                group.Add(CheckStatus.Pass, $"{fam} cross-resolver check",
                    "Every resolvable domain matched at least one reference resolver.");
            else
            {
                if (unreachable.Count > 0)
                    group.Add(CheckStatus.Warn, $"{fam} reference resolvers unreachable",
                        $"{string.Join(", ", unreachable)} - public DNS (port 53) may be blocked on this network.");
                if (failed.Count > 0)
                    group.Add(CheckStatus.Warn, $"{fam} public site resolved to a non-public address",
                        $"{string.Join(", ", failed)} - your Local resolver returned a private / loopback IP for a " +
                        "public site (captive portal, or DNS pharming). CDN / geo / corporate-proxy differences are " +
                        "excluded, so review these.");
            }
        }

        /// <summary>True if any Local answer is a loopback or private/bogon address - the real
        /// red flag for a public hostname (captive portal or DNS pharming), versus benign CDN
        /// or corporate-proxy steering where every answer is still a public address.</summary>
        private static bool LocalHasNonPublic(List<IPAddress> local)
        {
            foreach (var a in local)
                if (IPAddress.IsLoopback(a) || IsPrivate(a)) return true;
            return false;
        }

        /// <summary>True if at least two reference resolvers' answer sets share a network prefix
        /// - i.e. they agree on where the host lives. When they don't, the host is CDN/anycast
        /// distributed and a Local divergence is expected rather than suspicious.</summary>
        private static bool ReferencesAgree(IReadOnlyList<List<IPAddress>> refLists, int bits)
        {
            for (int i = 0; i < refLists.Count; i++)
            {
                if (refLists[i] is not { Count: > 0 }) continue;
                for (int j = i + 1; j < refLists.Count; j++)
                {
                    if (refLists[j] is not { Count: > 0 }) continue;
                    foreach (var a in refLists[i])
                        foreach (var b in refLists[j])
                            if (SamePrefix(a, b, bits)) return true;
                }
            }
            return false;
        }

        /// <summary>Best match level between the local answer set and one resolver's set.</summary>
        private static (string Text, int Rank) MatchTier(
            List<IPAddress> local, List<IPAddress> reference, int bits1, int bits2,
            string tier1, string tier2)
        {
            if (reference.Count == 0) return ("fail", 0);
            if (local.Count == 0) return ("n/a", 0);

            foreach (var a in local)
                foreach (var b in reference)
                    if (a.Equals(b)) return ("identical", 3);

            foreach (var a in local)
                foreach (var b in reference)
                    if (SamePrefix(a, b, bits1)) return (tier1, 2);

            foreach (var a in local)
                foreach (var b in reference)
                    if (SamePrefix(a, b, bits2)) return (tier2, 1);

            return ("no match", 0);
        }

        /// <summary>True if the two addresses share their first <paramref name="bits"/> bits.</summary>
        private static bool SamePrefix(IPAddress a, IPAddress b, int bits)
        {
            if (a.AddressFamily != b.AddressFamily) return false;
            byte[] x = a.GetAddressBytes(), y = b.GetAddressBytes();
            int whole = bits / 8, rem = bits % 8;
            for (int i = 0; i < whole; i++)
                if (x[i] != y[i]) return false;
            if (rem > 0)
            {
                int mask = (0xFF << (8 - rem)) & 0xFF;
                if ((x[whole] & mask) != (y[whole] & mask)) return false;
            }
            return true;
        }

        private static string Row(string valid, string domain, string local, string c1, string c2, string c3)
            => $"{Trunc(valid, 5),-5} {Trunc(domain, 18),-18} {Trunc(local, 7),-7} " +
               $"{Trunc(c1, 10),-10} {Trunc(c2, 10),-10} {Trunc(c3, 10),-10}";

        private static string Trunc(string s, int w) => s.Length <= w ? s : s.Substring(0, w);

        private static List<IPAddress> LocalLookup(string host, AddressFamily family)
        {
            try
            {
                return ResolveHost(host)
                          .Where(a => a.AddressFamily == family)
                          .ToList();
            }
            catch { return new List<IPAddress>(); }
        }

        /// <summary>Global (2000::/3) IPv6 connectivity on an active, non-loopback adapter.</summary>
        private static bool IsIPv6Enabled()
        {
            if (!Socket.OSSupportsIPv6) return false;
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up) continue;
                if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                foreach (var ua in nic.GetIPProperties().UnicastAddresses)
                {
                    var a = ua.Address;
                    if (a.AddressFamily != AddressFamily.InterNetworkV6) continue;
                    if (a.IsIPv6LinkLocal || a.IsIPv6SiteLocal || IPAddress.IsLoopback(a)) continue;
                    if ((a.GetAddressBytes()[0] & 0xE0) == 0x20) return true; // 2000::/3 global unicast
                }
            }
            return false;
        }

        /// <summary>Resolves the whole domain set against one DNS server (A, and AAAA if requested).</summary>
        private static Dictionary<string, (List<IPAddress> A, List<IPAddress> Aaaa)> QueryServerAll(
            string server, bool includeV6, string[] domains)
        {
            var result = new Dictionary<string, (List<IPAddress>, List<IPAddress>)>();
            foreach (var d in domains) result[d] = (new List<IPAddress>(), new List<IPAddress>());

            string domainList = string.Join(",", domains.Select(d => $"'{d}'"));
            string aaaaBlock = includeV6
                ? "  try{ $q=@(Resolve-DnsName -Server $s -Name $d -Type AAAA -DnsOnly -ErrorAction SilentlyContinue | " +
                  "Where-Object {$_.Type -eq 'AAAA'} | ForEach-Object {$_.IPAddress}) }catch{}\n"
                : "";

            string script =
                $"$s='{server}'\n" +
                $"$ds=@({domainList})\n" +
                "$r=[ordered]@{}\n" +
                "foreach($d in $ds){\n" +
                "  $a=@(); $q=@()\n" +
                "  try{ $a=@(Resolve-DnsName -Server $s -Name $d -Type A -DnsOnly -ErrorAction SilentlyContinue | " +
                "Where-Object {$_.Type -eq 'A'} | ForEach-Object {$_.IPAddress}) }catch{}\n" +
                aaaaBlock +
                "  $r[$d]=[ordered]@{ A=@($a); AAAA=@($q) }\n" +
                "}\n" +
                "$r | ConvertTo-Json -Compress -Depth 4";

            var root = RunPowerShellJson(script, NetProbeTimeoutMs);
            if (root == null || root.Value.ValueKind != JsonValueKind.Object) return result;

            foreach (var prop in root.Value.EnumerateObject())
            {
                if (!result.ContainsKey(prop.Name)) continue;
                var obj = prop.Value;
                var a = obj.TryGetProperty("A", out var ae) ? ParseIps(ae) : new List<IPAddress>();
                var q = obj.TryGetProperty("AAAA", out var qe) ? ParseIps(qe) : new List<IPAddress>();
                result[prop.Name] = (a, q);
            }
            return result;
        }

        /// <summary>Parses a JSON value (array, single string, or absent) into IPAddresses.</summary>
        private static List<IPAddress> ParseIps(JsonElement e)
        {
            var list = new List<IPAddress>();
            void Add(string? s) { if (s != null && IPAddress.TryParse(s, out var ip)) list.Add(ip); }

            if (e.ValueKind == JsonValueKind.Array)
                foreach (var item in e.EnumerateArray())
                    if (item.ValueKind == JsonValueKind.String) Add(item.GetString());
            else if (e.ValueKind == JsonValueKind.String)
                Add(e.GetString());
            return list;
        }

        // ----------------------------------------------------------------- //
        // Router discovery helpers
        // ----------------------------------------------------------------- //
        private static IPAddress? GetDefaultGatewayV4()
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up) continue;
                if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                foreach (var g in nic.GetIPProperties().GatewayAddresses)
                {
                    if (g.Address.AddressFamily == AddressFamily.InterNetwork &&
                        !g.Address.Equals(IPAddress.Any))
                        return g.Address;
                }
            }
            return null;
        }

        /// <summary>One connected wireless interface, as reported by <c>netsh wlan show interfaces</c>.</summary>
        private sealed class WlanInfo
        {
            public string Interface = "";   // adapter/connection name (e.g. "Wi-Fi")
            public string Ssid = "";        // the network name
            public string Bssid = "";       // the access point's MAC - identifies the node on a mesh
            public string Signal = "";      // e.g. "84%"
            public string Radio = "";       // e.g. "802.11ax"
            public string Band = "";        // e.g. "5 GHz"
            public string Channel = "";     // e.g. "44"
            /// <summary>Other radios of the same AP (Wi-Fi 6E/7 multi-band), e.g. "72:62:8B:45:2C:E4 (5 GHz, ch 48)".</summary>
            public List<string> Colocated = new();
        }

        /// <summary>
        /// Parses <c>netsh wlan show interfaces</c> into one <see cref="WlanInfo"/> per wireless
        /// interface. The "SSID" / "BSSID" / "Channel" labels are acronyms/loanwords Windows keeps
        /// untranslated, so they are matched directly; signal is matched by its label and, as a
        /// locale-independent fallback, by a value ending in "%". Returns an empty list when there
        /// is no wireless interface or Wi-Fi is off.
        /// </summary>
        private static List<WlanInfo> QueryWlanInterfaces()
        {
            var list = new List<WlanInfo>();
            string? output = RunCapture("netsh.exe", "wlan show interfaces", 8000);
            if (string.IsNullOrWhiteSpace(output)) return list;

            WlanInfo? cur = null;
            bool inColocated = false;   // inside the indented "Colocated APs" sub-list
            foreach (var raw in output.Replace("\r\n", "\n").Split('\n'))
            {
                string line = raw.Trim();

                // Newer builds (Wi-Fi 6E/7) list the AP's other radios under "Colocated APs" as
                // "BSSID: xx:..,  Band: 5 GHz,  Channel: 48". These are NOT the associated AP, so they
                // must not be read as the BSSID field (older code did, showing the wrong radio).
                if (line.StartsWith("COLOCATED", StringComparison.OrdinalIgnoreCase))
                {
                    inColocated = true;
                    continue;
                }
                if (inColocated && cur != null && line.StartsWith("BSSID", StringComparison.OrdinalIgnoreCase) && line.Contains(','))
                {
                    cur.Colocated.Add(FormatColocated(line));
                    continue;
                }
                inColocated = false;

                int colon = line.IndexOf(':');
                if (colon <= 0) continue;

                string key = line.Substring(0, colon).Trim();
                string val = line.Substring(colon + 1).Trim();
                if (val.Length == 0) continue;
                string keyUp = key.ToUpperInvariant();

                // "Name" begins each interface block. On a localized Windows the label may differ;
                // fall back to opening a block lazily when SSID/BSSID arrive with none open.
                if (keyUp == "NAME")
                {
                    cur = new WlanInfo { Interface = val };
                    list.Add(cur);
                    continue;
                }

                bool isField = keyUp is "SSID" or "BSSID" or "AP BSSID" or "SIGNAL" or "RADIO TYPE" or "BAND" or "CHANNEL";
                if (cur == null && (isField || val.EndsWith("%")))
                {
                    cur = new WlanInfo();
                    list.Add(cur);
                }
                if (cur == null) continue;

                switch (keyUp)
                {
                    case "SSID":       cur.Ssid = val; break;
                    case "BSSID":                                 // pre-6E builds
                    case "AP BSSID":   cur.Bssid = val; break;   // Windows 11 24H2+
                    case "SIGNAL":     cur.Signal = val; break;
                    case "RADIO TYPE": cur.Radio = val; break;
                    case "BAND":       cur.Band = val; break;
                    case "CHANNEL":    cur.Channel = val; break;
                    default:
                        if (cur.Signal.Length == 0 && val.EndsWith("%")) cur.Signal = val;  // localized "Signal" label
                        break;
                }
            }
            return list;
        }

        /// <summary>
        /// The SSID of the first connected Wi-Fi interface, or null when there is none (wired only,
        /// Wi-Fi off, hidden SSID, or the name withheld because location access is denied to desktop
        /// apps on newer Windows 11 builds). Runs <c>netsh</c>, so call it off the UI thread.
        /// </summary>
        public static string? CurrentWifiSsid()
        {
            try
            {
                foreach (var w in QueryWlanInterfaces())
                    if (w.Ssid.Length > 0) return w.Ssid;
            }
            catch { /* best effort - the status bar falls back to the plain text */ }
            return null;
        }

        /// <summary>Turns a colocated-AP line ("BSSID: 72:62:..,  Band: 5 GHz,  Channel: 48") into
        /// "72:62:8B:45:2C:E4 (5 GHz, ch 48)". Labels other than BSSID may be localized, so values are
        /// taken positionally (MAC first, then any band / channel parts).</summary>
        private static string FormatColocated(string line)
        {
            var parts = line.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            static string Val(string part) { int c = part.IndexOf(':'); return c >= 0 ? part[(c + 1)..].Trim() : part; }
            string mac = parts.Length > 0 ? Val(parts[0]).ToUpperInvariant() : "";
            var rest = new List<string>();
            for (int i = 1; i < parts.Length; i++)
            {
                string v = Val(parts[i]);
                if (v.Length == 0) continue;
                rest.Add(v.All(char.IsDigit) ? $"ch {v}" : v);
            }
            return rest.Count > 0 ? $"{mac} ({string.Join(", ", rest)})" : mac;
        }

        /// <summary>Returns the "AA-BB-CC" OUI prefix of a colon/dash MAC string, or "" if unparseable.</summary>
        private static string OuiFromMac(string mac)
        {
            var parts = mac.Split(new[] { ':', '-' }, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 3) return "";
            return $"{parts[0]}-{parts[1]}-{parts[2]}".ToUpperInvariant();
        }

        private static IPAddress? GetPrimaryDns()
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up) continue;
                if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                foreach (var d in nic.GetIPProperties().DnsAddresses)
                {
                    if (!IPAddress.IsLoopback(d)) return d;
                }
            }
            return null;
        }

        [DllImport("iphlpapi.dll", ExactSpelling = true)]
        private static extern int SendARP(int destIp, int srcIp, byte[] macAddr, ref int macAddrLen);

        private static byte[]? GetMacViaArp(IPAddress ip)
        {
            try
            {
                int dest = BitConverter.ToInt32(ip.GetAddressBytes(), 0);
                var mac = new byte[6];
                int len = mac.Length;
                if (SendARP(dest, 0, mac, ref len) == 0 && len >= 6)
                    return mac;
            }
            catch { /* iphlpapi unavailable */ }
            return null;
        }

        private sealed class UpnpDevice
        {
            public string? Server;
            public string? FriendlyName;
            public string? Manufacturer;
            public string? ModelName;
            public string? ModelNumber;
            public string? ModelDescription;
        }

        /// <summary>SSDP M-SEARCH for an Internet Gateway Device, then fetch its description XML.</summary>
        private static UpnpDevice? DiscoverUpnpRouter(IPAddress gateway)
        {
            string? location = null;
            string? server = null;

            try
            {
                using var udp = new UdpClient();
                udp.Client.ReceiveTimeout = 1200;
                var multicast = new IPEndPoint(IPAddress.Parse("239.255.255.250"), 1900);
                string req =
                    "M-SEARCH * HTTP/1.1\r\n" +
                    "HOST: 239.255.255.250:1900\r\n" +
                    "MAN: \"ssdp:discover\"\r\n" +
                    "MX: 2\r\n" +
                    "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
                byte[] data = Encoding.ASCII.GetBytes(req);
                udp.Send(data, data.Length, multicast);

                var stop = DateTime.UtcNow.AddSeconds(3);
                while (DateTime.UtcNow < stop)
                {
                    try
                    {
                        var from = new IPEndPoint(IPAddress.Any, 0);
                        byte[] resp = udp.Receive(ref from);
                        string text = Encoding.ASCII.GetString(resp);

                        string? loc = HeaderValue(text, "LOCATION");
                        string? srv = HeaderValue(text, "SERVER");

                        // Prefer the response that actually came from the gateway.
                        if (loc != null && from.Address.Equals(gateway))
                        {
                            location = loc; server = srv; break;
                        }
                        if (loc != null && location == null)
                        {
                            location = loc; server = srv;
                        }
                    }
                    catch (SocketException) { break; } // receive timeout
                }
            }
            catch { return null; }

            var dev = new UpnpDevice { Server = server };
            if (location == null)
                return server != null ? dev : null;

            try
            {
                string xml = Http.GetStringAsync(location).GetAwaiter().GetResult();
                var doc = XDocument.Parse(xml);
                var d = doc.Descendants().FirstOrDefault(e => e.Name.LocalName == "device");
                string? Get(string n) =>
                    d?.Elements().FirstOrDefault(e => e.Name.LocalName == n)?.Value?.Trim();

                dev.FriendlyName = Get("friendlyName");
                dev.Manufacturer = Get("manufacturer");
                dev.ModelName = Get("modelName");
                dev.ModelNumber = Get("modelNumber");
                dev.ModelDescription = Get("modelDescription");
            }
            catch { /* keep whatever the SSDP banner gave us */ }

            return dev;
        }

        private static string? HeaderValue(string httpText, string name)
        {
            foreach (var line in httpText.Split('\n'))
            {
                int colon = line.IndexOf(':');
                if (colon <= 0) continue;
                if (line.Substring(0, colon).Trim().Equals(name, StringComparison.OrdinalIgnoreCase))
                    return line.Substring(colon + 1).Trim();
            }
            return null;
        }

        // ----------------------------------------------------------------- //
        // Lookups (all best-effort; empty string on failure)
        // ----------------------------------------------------------------- //
        private static string LookupOuiVendor(string oui)
        {
            try
            {
                return Http.GetStringAsync($"https://api.macvendors.com/{oui}")
                           .GetAwaiter().GetResult().Trim();
            }
            catch { return ""; }
        }

        private static string LookupIpOrg(string ip)
        {
            try
            {
                string json = Http.GetStringAsync(
                    $"http://ip-api.com/json/{ip}?fields=status,isp,org,as,city,regionName,country")
                    .GetAwaiter().GetResult();
                using var doc = JsonDocument.Parse(json);
                var r = doc.RootElement;
                if (r.TryGetProperty("status", out var st) && st.GetString() != "success") return "";

                string isp = Str(r, "isp");
                string asn = Str(r, "as");
                string city = Str(r, "regionName");
                string country = Str(r, "country");

                var sb = new StringBuilder();
                if (isp.Length > 0) sb.Append(isp);
                if (asn.Length > 0) sb.Append(sb.Length > 0 ? $"  ({asn})" : asn);
                string loc = string.Join(", ", new[] { city, country }.Where(s => s.Length > 0));
                if (loc.Length > 0) sb.Append($"  -  {loc}");
                return sb.ToString();
            }
            catch { return ""; }
        }

        private static string Str(JsonElement e, string p)
        {
            if (!e.TryGetProperty(p, out var v)) return "";
            return v.ValueKind switch
            {
                JsonValueKind.String => v.GetString() ?? "",
                JsonValueKind.Number => v.GetRawText(),
                JsonValueKind.True => "true",
                JsonValueKind.False => "false",
                _ => "",
            };
        }

        /// <summary>Names a recognised public resolver from its egress IP / PTR / org text.</summary>
        private static string KnownResolverName(IPAddress ip, string ptr, string org)
        {
            string hay = (ptr + " " + org).ToLowerInvariant();
            if (hay.Contains("cloudflare")) return "Cloudflare (1.1.1.1)";
            if (hay.Contains("google")) return "Google Public DNS (8.8.8.8)";
            if (hay.Contains("opendns") || hay.Contains("umbrella")) return "OpenDNS";
            if (hay.Contains("quad9")) return "Quad9 (9.9.9.9)";
            if (hay.Contains("adguard")) return "AdGuard DNS";

            string s = ip.ToString();
            if (s is "1.1.1.1" or "1.0.0.1") return "Cloudflare (1.1.1.1)";
            if (s is "8.8.8.8" or "8.8.4.4") return "Google Public DNS (8.8.8.8)";
            if (s is "9.9.9.9" or "149.112.112.112") return "Quad9 (9.9.9.9)";
            if (s.StartsWith("208.67.")) return "OpenDNS";
            return "";
        }

        private static string[] ResolveTxt(string name)
        {
            string script =
                $"@(Resolve-DnsName -Type TXT -Name '{name}' -ErrorAction SilentlyContinue | " +
                "Where-Object {$_.Type -eq 'TXT'} | Select-Object -Expand Strings) | " +
                "ConvertTo-Json -Compress";
            var root = RunPowerShellJson(script, NetProbeTimeoutMs);
            if (root == null) return Array.Empty<string>();

            var list = new List<string>();
            if (root.Value.ValueKind == JsonValueKind.Array)
                foreach (var e in root.Value.EnumerateArray())
                    if (e.ValueKind == JsonValueKind.String) list.Add(e.GetString()!);
            else if (root.Value.ValueKind == JsonValueKind.String)
                list.Add(root.Value.GetString()!);
            return list.ToArray();
        }
    }
}
