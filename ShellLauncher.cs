// Copyright (c) 2026 LanDen Labs - Dennis Lang

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Media;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace B4Browse
{
    /// <summary>
    /// Opens Windows consoles / settings pages / folders (ms-settings:, *.msc, *.cpl, explorer, ...)
    /// with immediate feedback. On a busy PC the shell can take many seconds to bring a console up,
    /// and because <c>Process.Start</c> with shell-execute used to run on the UI thread the window
    /// froze meanwhile - so a click looked ignored, the user clicked again, and several copies
    /// appeared at once. This helper instead:
    /// <list type="bullet">
    /// <item>plays a short click and shows an "Opening ..." toast at the cursor right away;</item>
    /// <item>launches on a worker thread, so the UI stays responsive;</item>
    /// <item>ignores repeat clicks on the same target while it is still launching (and briefly after).</item>
    /// </list>
    /// Errors are reported in a message box, as before.
    /// </summary>
    public static class ShellLauncher
    {
        /// <summary>Repeat clicks on the same target within this window (after the launch completed) are ignored.</summary>
        private const int RepeatGuardMs = 4000;

        private static readonly Dictionary<string, DateTime> _recent = new(StringComparer.OrdinalIgnoreCase);
        private static readonly HashSet<string> _inFlight = new(StringComparer.OrdinalIgnoreCase);

        /// <summary>
        /// Shell-opens <paramref name="target"/> (with optional <paramref name="args"/>). Call from the
        /// UI thread. <paramref name="what"/> names it in the toast; derived from the target when null.
        /// </summary>
        public static void Open(Control? owner, string target, string? args = null, string? what = null)
        {
            string key = target + "\u0001" + (args ?? "");
            what ??= Describe(target, args);

            if (_inFlight.Contains(key) ||
                (_recent.TryGetValue(key, out var at) && (DateTime.Now - at).TotalMilliseconds < RepeatGuardMs))
            {
                LaunchToast.Show($"Already opening {what} - it can take a few seconds to appear.", done: true);
                return;
            }

            _inFlight.Add(key);
            ClickSound.Play();
            var toast = LaunchToast.Show($"Opening {what} ...", done: false);
            Form? form = owner?.FindForm();
            if (form != null) form.Cursor = Cursors.AppStarting;

            var psi = args == null ? new ProcessStartInfo(target) : new ProcessStartInfo(target, args);
            psi.UseShellExecute = true;

            var ui = SynchronizationContext.Current;
            Task.Run(() => { using var _ = Process.Start(psi); }).ContinueWith(t =>
            {
                void Finish()
                {
                    _inFlight.Remove(key);
                    _recent[key] = DateTime.Now;
                    if (form != null && !form.IsDisposed) form.Cursor = Cursors.Default;
                    if (t.Exception != null)
                    {
                        toast.CloseSoon(0);
                        string msg = t.Exception.GetBaseException().Message;
                        CopyableMessageBox.Show(form, $"Could not open '{target}': {msg}", "B4-Browse",
                            MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    }
                    else
                    {
                        toast.SetText($"✓ {what} launched - it may take a moment to appear.");
                        toast.CloseSoon(2500);
                    }
                }
                if (ui != null) ui.Post(_ => Finish(), null); else Finish();
            }, TaskScheduler.Default);
        }

        /// <summary>Friendly name for a launch target, for the toast text.</summary>
        private static string Describe(string target, string? args)
        {
            string t = target.Trim().ToLowerInvariant();
            if (t.StartsWith("ms-settings:")) return "Windows Settings";
            if (t.StartsWith("windowsdefender:")) return "Windows Security";
            if (t.StartsWith("ms-windows-store:")) return "Microsoft Store";
            if (t.StartsWith("http://") || t.StartsWith("https://")) return "the web page";
            string file = Path.GetFileName(t);
            return file switch
            {
                "ncpa.cpl" => "Network Connections",
                "devmgmt.msc" => "Device Manager",
                "diskmgmt.msc" => "Disk Management",
                "services.msc" => "Services",
                "eventvwr.msc" => "Event Viewer",
                "taskschd.msc" => "Task Scheduler",
                "wf.msc" => "Windows Firewall",
                "certlm.msc" => "Certificates",
                "lusrmgr.msc" => "Local Users and Groups",
                "netplwiz.exe" => "User Accounts",
                "taskmgr.exe" => "Task Manager",
                "systempropertiesprotection.exe" => "System Protection",
                "explorer.exe" => "File Explorer",
                "notepad.exe" => "Notepad",
                "chrome.exe" => "Chrome",
                _ when Directory.Exists(target) => "the folder",
                _ when args == null && File.Exists(target) => Path.GetFileName(target),
                _ => Path.GetFileNameWithoutExtension(target),
            };
        }

        // ---- Click sound -------------------------------------------------- //

        /// <summary>A short synthesized "tick" (built in memory, so it plays regardless of the Windows
        /// sound scheme, which often has the navigation click turned off).</summary>
        private static class ClickSound
        {
            private static SoundPlayer? _player;

            public static void Play()
            {
                try
                {
                    _player ??= Build();
                    _player.Play();   // async
                }
                catch { /* no audio device - the toast still shows */ }
            }

            private static SoundPlayer Build()
            {
                const int rate = 22050;
                const double seconds = 0.07;
                int n = (int)(rate * seconds);
                var ms = new MemoryStream();
                using (var w = new BinaryWriter(ms, System.Text.Encoding.ASCII, leaveOpen: true))
                {
                    int dataLen = n * 2;
                    w.Write("RIFF"u8.ToArray()); w.Write(36 + dataLen); w.Write("WAVE"u8.ToArray());
                    w.Write("fmt "u8.ToArray()); w.Write(16); w.Write((short)1); w.Write((short)1);
                    w.Write(rate); w.Write(rate * 2); w.Write((short)2); w.Write((short)16);
                    w.Write("data"u8.ToArray()); w.Write(dataLen);
                    for (int i = 0; i < n; i++)
                    {
                        double t = (double)i / rate;
                        // Two-step rising blip (880 -> 1320 Hz) with a fast decay: reads as "click / go".
                        double f = t < seconds / 2 ? 880 : 1320;
                        double env = Math.Exp(-t * 45) * Math.Min(1, i / 40.0);
                        w.Write((short)(Math.Sin(2 * Math.PI * f * t) * env * 0.35 * short.MaxValue));
                    }
                }
                ms.Position = 0;
                var p = new SoundPlayer(ms);
                p.Load();
                return p;
            }
        }

        // ---- Toast -------------------------------------------------------- //

        /// <summary>A small, non-activating, top-most caption shown at the mouse cursor.</summary>
        private sealed class LaunchToast : Form
        {
            private static LaunchToast? _current;
            private readonly Label _label;
            private readonly System.Windows.Forms.Timer _timer = new() { Interval = 40 };
            private int _holdMs;

            protected override bool ShowWithoutActivation => true;

            protected override CreateParams CreateParams
            {
                get
                {
                    var cp = base.CreateParams;
                    cp.ExStyle |= 0x08000000 /* WS_EX_NOACTIVATE */ | 0x00000080 /* WS_EX_TOOLWINDOW */;
                    return cp;
                }
            }

            private LaunchToast()
            {
                FormBorderStyle = FormBorderStyle.None;
                ShowInTaskbar = false;
                TopMost = true;
                StartPosition = FormStartPosition.Manual;
                BackColor = Theme.Link;   // 2px accent border around the inner label
                Padding = new Padding(2);
                AutoSize = true;
                AutoSizeMode = AutoSizeMode.GrowAndShrink;
                _label = new Label
                {
                    AutoSize = true,
                    Font = Theme.Scaled("Segoe UI", 10f, FontStyle.Bold),
                    BackColor = Theme.Toolbar,
                    ForeColor = Theme.Text,
                    Padding = new Padding(12, 8, 12, 8),
                };
                Controls.Add(_label);
                _timer.Tick += (_, _) =>
                {
                    if (_holdMs > 0) { _holdMs -= _timer.Interval; return; }
                    Opacity -= 0.08;
                    if (Opacity <= 0.05) { _timer.Stop(); Close(); }
                };
            }

            /// <summary>Shows (or re-uses) the toast at the cursor. A pending one stays until <see cref="CloseSoon"/>.</summary>
            public static LaunchToast Show(string text, bool done)
            {
                var t = _current is { IsDisposed: false } ? _current : new LaunchToast();
                _current = t;
                t._timer.Stop();
                t.Opacity = 0.97;
                t.SetText(text);
                Point p = Cursor.Position;
                Rectangle wa = Screen.FromPoint(p).WorkingArea;
                Size sz = t.PreferredSize;
                t.Location = new Point(Math.Clamp(p.X + 18, wa.Left, wa.Right - sz.Width),
                                       Math.Clamp(p.Y + 20, wa.Top, wa.Bottom - sz.Height));
                if (!t.Visible) t.Show();
                if (done) t.CloseSoon(2000);
                return t;
            }

            public void SetText(string text)
            {
                if (IsDisposed) return;
                _label.Text = text;
            }

            /// <summary>Holds for <paramref name="holdMs"/>, then fades out and closes.</summary>
            public void CloseSoon(int holdMs)
            {
                if (IsDisposed) return;
                _holdMs = holdMs;
                _timer.Start();
            }

            protected override void Dispose(bool disposing)
            {
                if (disposing) _timer.Dispose();
                if (_current == this) _current = null;
                base.Dispose(disposing);
            }
        }
    }
}
