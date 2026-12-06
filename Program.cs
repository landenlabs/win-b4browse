// Copyright (c) 2026 LanDen Labs - Dennis Lang

using System;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace B4Browse
{
    /// <summary>
    /// B4-Browse - confirms the machine is in a safe state before browsing.
    ///
    /// GUI:        B4Browse.exe
    /// Headless:   B4Browse.exe --run &lt;scope&gt; [--out &lt;file&gt;]
    ///               scope = scan | chrome | services | processes | startup |
    ///                       installed | devices | events | all
    ///             B4Browse.exe --report        (alias for --run scan)
    ///             B4Browse.exe --inventory     (alias for --run all)
    ///             B4Browse.exe --help          (show usage and exit)
    ///
    /// Author: Dennis Lang - LanDen Labs - 2026
    /// </summary>
    static class Program
    {
        [STAThread]
        static void Main()
        {
            var args = Environment.GetCommandLineArgs();

            // GUI-only "--section <key>" (from the Run-as-Admin relaunch): strip it before the
            // headless detection below, which treats any other dash argument as a headless run.
            string? startSection = null;
            int si = Array.FindIndex(args, a => a.Equals(Elevation.SectionArg, StringComparison.OrdinalIgnoreCase));
            if (si >= 0)
            {
                if (si + 1 < args.Length && !args[si + 1].StartsWith("-")) startSection = args[si + 1];
                args = args.Where((_, i) => i != si && !(startSection != null && i == si + 1)).ToArray();
            }

            // Crash/exception logging to %LOCALAPPDATA%\B4Browse\logs - before any window exists.
            int tc = Array.FindIndex(args, a => a.Equals("--test-crash", StringComparison.OrdinalIgnoreCase));
            string? crashKind = tc >= 0 ? (tc + 1 < args.Length ? args[tc + 1].ToLowerInvariant() : "ui") : null;
            bool headless = args.Skip(1).Any(a => a.StartsWith("-") || a.StartsWith("/"));
            CrashLog.Install(gui: !headless || crashKind == "ui");

            if (crashKind != null)
            {
                TestCrash(crashKind);
                return;
            }

            if (args.Any(a => a is "--help" or "-h" or "/?" or "-?" or "/help"))
            {
                PrintHelp();
                return;
            }

            int run = Array.FindIndex(args, a => a.Equals("--run", StringComparison.OrdinalIgnoreCase));
            if (run >= 0)
            {
                string scope = (run + 1 < args.Length && !args[run + 1].StartsWith("-")) ? args[run + 1] : "all";
                RunHeadless(scope, OutPath(args));
                return;
            }
            if (args.Any(a => a.Equals("--report", StringComparison.OrdinalIgnoreCase)))
            {
                RunHeadless("scan", OutPath(args));
                return;
            }
            if (args.Any(a => a.Equals("--inventory", StringComparison.OrdinalIgnoreCase)))
            {
                RunHeadless("all", OutPath(args));
                return;
            }

            int dump = Array.FindIndex(args, a => a.Equals("--dump-scripts", StringComparison.OrdinalIgnoreCase));
            if (dump >= 0)
            {
                string dir = (dump + 1 < args.Length && !args[dump + 1].StartsWith("-")) ? args[dump + 1] : "scripts";
                DumpScripts(dir);
                return;
            }

            ApplicationConfiguration.Initialize();
            Theme.Load();
            Theme.Apply(Theme.Current); // apply saved light/dark mode before any window is shown
            Application.Run(new MainForm(startSection));
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool AttachConsole(int dwProcessId);
        private const int ATTACH_PARENT_PROCESS = -1;

        /// <summary>
        /// B4Browse is a GUI-subsystem (WinExe) app, so it is not attached to the
        /// console that launched it and Console output is otherwise discarded. Attach to
        /// the parent console (if any) and rebind stdout/stderr so the headless and
        /// --help text appears in the terminal. A no-op when launched without a console
        /// (e.g. from Explorer).
        /// </summary>
        private static void EnsureConsole()
        {
            try
            {
                if (!AttachConsole(ATTACH_PARENT_PROCESS)) return;
                var stdout = new StreamWriter(Console.OpenStandardOutput()) { AutoFlush = true };
                Console.SetOut(stdout);
                var stderr = new StreamWriter(Console.OpenStandardError()) { AutoFlush = true };
                Console.SetError(stderr);
            }
            catch { /* no parent console to attach to */ }
        }

        static void PrintHelp()
        {
            EnsureConsole();

            // Per-tab scopes come from the report catalog so this stays in sync; "all" is
            // appended by Reports.Scopes and runs every scope.
            string scopes = string.Join(", ", Reports.Scopes);

            Console.WriteLine($@"{AppInfo.Product} {AppInfo.Version} - Chrome safety & system-posture checker
{AppInfo.Copyright}

USAGE:
  B4Browse.exe                 Launch the GUI (default; no arguments).
  B4Browse.exe --run <scope>   Run checks headless and print a text report.
  B4Browse.exe --report        Alias for: --run scan
  B4Browse.exe --inventory     Alias for: --run all
  B4Browse.exe --dump-scripts [dir]
                               Write every PowerShell script / external command the
                               app runs (one file per check) to [dir] (default: scripts).
  B4Browse.exe --help          Show this help and exit.

OPTIONS:
  --run <scope>        Which checks to run. Defaults to 'all' if <scope> is omitted.
  --out <file>         Also write the report text to <file> (headless modes only).
  --dump-scripts [dir] Extract the data-collection scripts to [dir] (run elevated for
                       full coverage of the Administrator-only checks).
  --help, -h, /?       Show this help and exit.

SCOPES:
  {scopes}

EXAMPLES:
  B4Browse.exe --run scan
  B4Browse.exe --run events --out events.txt
  B4Browse.exe --report");
        }

        static string? OutPath(string[] args)
        {
            // Accept --out, and the -out / -o short forms (the single-dash forms are easy
            // to type by mistake; treat them as the same flag rather than silently ignoring).
            int i = Array.FindIndex(args, a =>
                a.Equals("--out", StringComparison.OrdinalIgnoreCase) ||
                a.Equals("-out", StringComparison.OrdinalIgnoreCase) ||
                a.Equals("-o", StringComparison.OrdinalIgnoreCase));
            return (i >= 0 && i + 1 < args.Length) ? args[i + 1] : null;
        }

        static void RunHeadless(string scope, string? outPath)
        {
            EnsureConsole();

            if (!Reports.IsValidScope(scope))
            {
                Console.Error.WriteLine($"Unknown scope '{scope}'. Valid scopes: {string.Join(", ", Reports.Scopes)}");
                return;
            }

            try
            {
                // Progress goes to stderr (one line as each section starts and finishes) so
                // stdout stays a clean report - e.g. "SCAN (1 of 11) - started".
                var (text, _) = Reports.Build(scope, (n, total, label, done) =>
                    Console.Error.WriteLine($"{label} ({n} of {total}) - {(done ? "done" : "started")}"));

                Console.WriteLine(text);
                if (outPath != null) WriteOut(outPath, text);

                // Background-action failures (timeouts / stderr / bad output) are collected out of
                // band so the report stays clean; surface them on stderr so they aren't lost.
                FlushErrorLog();
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("Report failed: " + ex.Message);
            }
        }

        /// <summary>
        /// Headless "extract the collection scripts" mode. Turns on <see cref="ScriptDump"/>, then
        /// runs every check (via the 'all' report) so each PowerShell script and external command
        /// the app executes is written, one file per originating check, into <paramref name="dir"/>.
        /// Run elevated to also capture the Administrator-only checks.
        /// </summary>
        static void DumpScripts(string dir)
        {
            EnsureConsole();
            try
            {
                ScriptDump.Enable(dir);
                Console.Error.WriteLine($"Dumping collection scripts to {Path.GetFullPath(dir)} ...");

                // Exercising the 'all' report runs every catalog producer, which is what invokes
                // the PowerShell / external-command runners that ScriptDump hooks.
                Reports.Build("all", (n, total, label, done) =>
                    Console.Error.WriteLine($"{label} ({n} of {total}) - {(done ? "done" : "started")}"));

                ScriptDump.WriteIndex();
                Console.WriteLine($"Wrote {ScriptDump.FileCount} script file(s) + README.md to {Path.GetFullPath(dir)}");
                if (!Elevation.IsAdmin)
                    Console.Error.WriteLine("(not elevated: Administrator-only checks were skipped - " +
                        "re-run from an elevated prompt for full coverage)");
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("Dump failed: " + ex.Message);
            }
        }

        /// <summary>
        /// Hidden diagnostic: deliberately throws so each <see cref="CrashLog"/> handler can be
        /// verified end-to-end. <c>ui</c> = UI-thread exception (dialog, app keeps running),
        /// <c>thread</c> = background-thread exception (process terminates), <c>task</c> =
        /// unobserved faulted task (logged, process exits normally). Check the log afterwards.
        /// </summary>
        static void TestCrash(string kind)
        {
            EnsureConsole();
            Console.Error.WriteLine($"--test-crash {kind}: log = {CrashLog.LogPath}");
            switch (kind)
            {
                case "ui":
                    ApplicationConfiguration.Initialize();
                    var form = new Form { Text = "B4-Browse crash test", Width = 400, Height = 150 };
                    form.Shown += (_, _) => throw new InvalidOperationException("Test UI-thread crash (--test-crash ui)");
                    Application.Run(form);
                    break;
                case "thread":
                    var t = new System.Threading.Thread(() =>
                        throw new InvalidOperationException("Test background-thread crash (--test-crash thread)"));
                    t.Start();
                    t.Join();
                    break;
                case "task":
                    StartFaultedTask();   // separate frame so the task isn't kept alive by a local
                    System.Threading.Thread.Sleep(500);
                    GC.Collect(); GC.WaitForPendingFinalizers(); GC.Collect();
                    Console.Error.WriteLine("task fault collected - check the log");
                    break;
                default:
                    Console.Error.WriteLine("Use: --test-crash ui | thread | task");
                    break;
            }
        }

        [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
        static void StartFaultedTask() =>
            System.Threading.Tasks.Task.Run(new Action(() =>
                throw new InvalidOperationException("Test unobserved task (--test-crash task)")));

        /// <summary>Writes any recorded background-action errors to stderr (keeping stdout the clean report).</summary>
        static void FlushErrorLog()
        {
            var errors = ErrorLog.Snapshot();
            if (errors.Count == 0) return;

            Console.Error.WriteLine();
            Console.Error.WriteLine($"--- {errors.Count} background error(s) ---");
            foreach (var e in errors)
            {
                Console.Error.WriteLine($"[{e.Category}] {e.Source}: {e.Message}");
                if (!string.IsNullOrWhiteSpace(e.Detail))
                    Console.Error.WriteLine("    " + e.Detail.Replace("\n", "\n    "));
            }
        }

        static void WriteOut(string outPath, string text)
        {
            try
            {
                File.WriteAllText(outPath, text);
                Console.Error.WriteLine($"(written to {Path.GetFullPath(outPath)})");
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"(could not write {outPath}: {ex.Message})");
            }
        }
    }
}
