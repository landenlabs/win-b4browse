// Copyright (c) 2026 LanDen Labs - Dennis Lang

using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Globalization;
using System.Linq;
using System.Windows.Forms;

namespace B4Browse
{
    /// <summary>One named series shown on a <see cref="CalendarView"/> (e.g. "Wake"), with its colour
    /// in each theme. <see cref="Risk"/> series tint the whole day cell so it stands out.</summary>
    public sealed class CalendarSeries
    {
        public string Name = "";
        public Color Light = Color.SteelBlue;
        public Color Dark = Color.LightSteelBlue;
        public bool Risk;

        public CalendarSeries() { }
        public CalendarSeries(string name, Color light, Color dark, bool risk = false)
        { Name = name; Light = light; Dark = dark; Risk = risk; }

        public Color Color => Theme.IsDark ? Dark : Light;
    }

    /// <summary>
    /// How a list of arbitrary row objects maps onto a <see cref="CalendarView"/>: which date each
    /// row lands on and which series it counts toward. Pass one to <see cref="SortableGrid"/>'s
    /// <c>calendar:</c> argument to give any grid tab a "Calendar" toggle.
    /// </summary>
    public sealed class CalendarSpec
    {
        /// <summary>The (local) date/time a row belongs to; null = not shown on the calendar.</summary>
        public Func<object, DateTime?> Date = _ => null;

        /// <summary>The series a row counts toward; null = not counted (e.g. a duplicate signal).
        /// Defaults to a single "Items" series.</summary>
        public Func<object, string?> Series = _ => "Items";

        /// <summary>Legend order + colours. Series names not listed here get a fallback palette colour
        /// and are appended after the listed ones.</summary>
        public CalendarSeries[] SeriesOrder = Array.Empty<CalendarSeries>();

        /// <summary>Toolbar toggle label.</summary>
        public string ButtonLabel = "Calendar";
    }

    /// <summary>
    /// General-purpose, theme- and scale-aware month calendar that shows per-day counts of
    /// categorised items ("3 Wake, 2 Sleep"). Feed it with <see cref="SetItems"/>; it buckets the
    /// rows by <see cref="CalendarSpec.Date"/> and <see cref="CalendarSpec.Series"/>. Navigate with
    /// the ◀ / Today / ▶ buttons, the mouse wheel, or PageUp/PageDown/Home. Clicking a day that has
    /// items raises <see cref="DayActivated"/> (SortableGrid uses it to filter its list to that day).
    /// </summary>
    public sealed class CalendarView : UserControl
    {
        private readonly CalendarSpec _spec;
        private readonly Panel _top;
        private readonly Button _prev, _next, _today;
        private readonly Label _monthLabel;
        private readonly ToolTip _tip = new() { InitialDelay = 300, ReshowDelay = 100, AutoPopDelay = 15000 };

        // day (date only) -> series name -> count
        private Dictionary<DateTime, Dictionary<string, int>> _buckets = new();
        private List<CalendarSeries> _series = new();
        private DateTime _month = new(DateTime.Today.Year, DateTime.Today.Month, 1);
        private bool _userNavigated;     // once the user picks a month, a reload doesn't jump away
        private DateTime? _hoverDay;

        private Font _font = Theme.Scaled("Segoe UI", 9f);
        private Font _bold = Theme.Scaled("Segoe UI", 9f, FontStyle.Bold);
        private Font _monthFont = Theme.Scaled("Segoe UI", 11f, FontStyle.Bold);

        private static readonly Color[] Fallback =
        {
            Color.FromArgb(31, 119, 180), Color.FromArgb(255, 127, 14), Color.FromArgb(44, 160, 44),
            Color.FromArgb(148, 103, 189), Color.FromArgb(140, 86, 75), Color.FromArgb(23, 190, 207),
        };

        /// <summary>Raised when the user clicks a day that has at least one item (date only).</summary>
        public event Action<DateTime>? DayActivated;

        public CalendarView(CalendarSpec spec)
        {
            _spec = spec;
            Dock = DockStyle.Fill;
            DoubleBuffered = true;
            ResizeRedraw = true;
            SetStyle(ControlStyles.Selectable, true);
            BackColor = Theme.Surface;

            _top = new Panel { Dock = DockStyle.Top, Height = 40, BackColor = Theme.Toolbar };
            _prev = NavButton("◀", 8);
            _today = NavButton("Today", _prev.Right + 4, 64);
            _next = NavButton("▶", _today.Right + 4);
            _monthLabel = new Label
            {
                AutoSize = true, Left = _next.Right + 12, Top = 9, Font = _monthFont,
                ForeColor = Theme.Text, BackColor = Color.Transparent,
            };
            _prev.Click += (_, _) => ShowMonth(_month.AddMonths(-1), user: true);
            _next.Click += (_, _) => ShowMonth(_month.AddMonths(1), user: true);
            _today.Click += (_, _) => ShowMonth(DateTime.Today, user: true);
            _top.Controls.AddRange(new Control[] { _prev, _today, _next, _monthLabel });
            _top.Paint += PaintLegend;
            Controls.Add(_top);

            Theme.Changed += OnThemeChanged;
            Theme.ScaleChanged += OnScaleChanged;
            Disposed += (_, _) =>
            {
                Theme.Changed -= OnThemeChanged;
                Theme.ScaleChanged -= OnScaleChanged;
                _tip.Dispose();
            };
            UpdateMonthLabel();
        }

        private Button NavButton(string text, int left, int width = 34)
        {
            var b = new Button { Text = text, Left = left, Top = 6, Width = width, Height = 28, TabStop = false };
            Theme.StyleButton(b);
            return b;
        }

        // ---- Data ------------------------------------------------------------------ //

        /// <summary>Re-buckets the rows. Unless the user has navigated, jumps to the month of the
        /// newest dated row (or today when there is none).</summary>
        public void SetItems(IEnumerable<object> items)
        {
            var buckets = new Dictionary<DateTime, Dictionary<string, int>>();
            var seen = new HashSet<string>(StringComparer.Ordinal);
            DateTime? newest = null;
            foreach (var o in items)
            {
                DateTime? d;
                string? s;
                try { d = _spec.Date(o); s = _spec.Series(o); } catch { continue; }
                if (d is not { } dt || string.IsNullOrEmpty(s)) continue;
                var day = dt.Date;
                if (!buckets.TryGetValue(day, out var per)) buckets[day] = per = new Dictionary<string, int>();
                per[s] = per.TryGetValue(s, out int n) ? n + 1 : 1;
                seen.Add(s);
                if (newest == null || day > newest) newest = day;
            }

            // Listed series first (in the spec's order, always shown in the legend so its layout is
            // stable month to month), then any unlisted extras alphabetically.
            var series = _spec.SeriesOrder.ToList();
            int fb = 0;
            foreach (var extra in seen.Where(n => series.All(x => x.Name != n)).OrderBy(n => n, StringComparer.OrdinalIgnoreCase))
            {
                var c = Fallback[fb++ % Fallback.Length];
                series.Add(new CalendarSeries(extra, c, ControlPaint.Light(c, 0.4f)));
            }

            _buckets = buckets;
            _series = series;
            if (!_userNavigated) ShowMonth(newest ?? DateTime.Today, user: false);
            else { UpdateMonthLabel(); Invalidate(); _top.Invalidate(); }
        }

        /// <summary>Shows the month containing <paramref name="anyDay"/>.</summary>
        public void ShowMonth(DateTime anyDay, bool user = true)
        {
            _month = new DateTime(anyDay.Year, anyDay.Month, 1);
            if (user) _userNavigated = true;
            _hoverDay = null;
            UpdateMonthLabel();
            Invalidate();
            _top.Invalidate();
        }

        private int CountOn(DateTime day, string series)
            => _buckets.TryGetValue(day, out var per) && per.TryGetValue(series, out int n) ? n : 0;

        private void UpdateMonthLabel()
        {
            _monthLabel.Text = _month.ToString("MMMM yyyy", CultureInfo.CurrentCulture);
            _monthLabel.Font = _monthFont;
            _monthLabel.Top = Math.Max(2, (_top.Height - _monthLabel.PreferredHeight) / 2);
        }

        // ---- Theme / scale ----------------------------------------------------------- //

        private void OnThemeChanged()
        {
            if (IsHandleCreated) BeginInvoke(new Action(ApplyTheme)); else ApplyTheme();
        }

        private void ApplyTheme()
        {
            BackColor = Theme.Surface;
            _top.BackColor = Theme.Toolbar;
            _monthLabel.ForeColor = Theme.Text;
            foreach (var b in new[] { _prev, _today, _next }) Theme.StyleButton(b);
            Invalidate();
            _top.Invalidate();
        }

        private void OnScaleChanged()
        {
            if (IsHandleCreated) BeginInvoke(new Action(ApplyScale)); else ApplyScale();
        }

        private void ApplyScale()
        {
            _font.Dispose(); _bold.Dispose(); _monthFont.Dispose();
            _font = Theme.Scaled("Segoe UI", 9f);
            _bold = Theme.Scaled("Segoe UI", 9f, FontStyle.Bold);
            _monthFont = Theme.Scaled("Segoe UI", 11f, FontStyle.Bold);
            UpdateMonthLabel();
            Invalidate();
            _top.Invalidate();
        }

        // ---- Layout ------------------------------------------------------------------- //

        private DayOfWeek FirstDow => CultureInfo.CurrentCulture.DateTimeFormat.FirstDayOfWeek;

        /// <summary>First cell's date (the week containing the 1st, starting on the culture's first day).</summary>
        private DateTime GridStart
        {
            get
            {
                int offset = ((int)_month.DayOfWeek - (int)FirstDow + 7) % 7;
                return _month.AddDays(-offset);
            }
        }

        private int WeekRows
        {
            get
            {
                int days = (_month.AddMonths(1) - GridStart).Days;
                return (days + 6) / 7;
            }
        }

        private Rectangle GridArea
        {
            get
            {
                int top = _top.Bottom + DowHeight;
                return new Rectangle(6, top, Math.Max(70, ClientSize.Width - 12), Math.Max(60, ClientSize.Height - top - 6));
            }
        }

        private int DowHeight => _font.Height + 8;

        private Rectangle CellRect(int index)
        {
            var g = GridArea;
            int rows = WeekRows;
            int col = index % 7, row = index / 7;
            int x0 = g.Left + g.Width * col / 7, x1 = g.Left + g.Width * (col + 1) / 7;
            int y0 = g.Top + g.Height * row / rows, y1 = g.Top + g.Height * (row + 1) / rows;
            return new Rectangle(x0, y0, x1 - x0, y1 - y0);
        }

        private DateTime? DayAt(Point p)
        {
            var g = GridArea;
            if (!g.Contains(p)) return null;
            int col = Math.Clamp((p.X - g.Left) * 7 / g.Width, 0, 6);
            int row = Math.Clamp((p.Y - g.Top) * WeekRows / g.Height, 0, WeekRows - 1);
            return GridStart.AddDays(row * 7 + col);
        }

        // ---- Painting ----------------------------------------------------------------- //

        private void PaintLegend(object? sender, PaintEventArgs e)
        {
            // Legend (series swatch + month total), right of the month label.
            var g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            int x = _monthLabel.Right + 24;
            int sw = Math.Max(8, _font.Height - 6);
            int cy = _top.Height / 2;
            using var text = new SolidBrush(Theme.Subtle);
            var monthEnd = _month.AddMonths(1);
            foreach (var s in _series)
            {
                int total = 0;
                foreach (var (day, per) in _buckets)
                    if (day >= _month && day < monthEnd && per.TryGetValue(s.Name, out int n)) total += n;
                string label = $"{s.Name} ({total})";
                using (var b = new SolidBrush(s.Color))
                    g.FillEllipse(b, x, cy - sw / 2, sw, sw);
                x += sw + 4;
                var size = TextRenderer.MeasureText(g, label, _font);
                TextRenderer.DrawText(g, label, _font, new Point(x, cy - size.Height / 2), Theme.Subtle);
                x += size.Width + 14;
            }
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            var g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;

            // Weekday header row.
            var area = GridArea;
            var dtf = CultureInfo.CurrentCulture.DateTimeFormat;
            for (int c = 0; c < 7; c++)
            {
                var cell = CellRect(c);
                var dow = (DayOfWeek)(((int)FirstDow + c) % 7);
                var r = new Rectangle(cell.Left, _top.Bottom, cell.Width, DowHeight);
                TextRenderer.DrawText(g, dtf.GetAbbreviatedDayName(dow), _bold, r, Theme.Subtle,
                    TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter);
            }

            DateTime start = GridStart;
            int cells = WeekRows * 7;
            using var gridPen = new Pen(Theme.GridLine);
            for (int i = 0; i < cells; i++)
                PaintDay(g, start.AddDays(i), CellRect(i), gridPen);

            if (_buckets.Count == 0)
            {
                using var f = new Font("Segoe UI", 12f, FontStyle.Italic);
                TextRenderer.DrawText(g, "No dated items to show", f, area, Theme.Subtle,
                    TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter);
            }
        }

        private void PaintDay(Graphics g, DateTime day, Rectangle r, Pen gridPen)
        {
            bool inMonth = day.Month == _month.Month && day.Year == _month.Year;
            bool isToday = day == DateTime.Today;
            _buckets.TryGetValue(day, out var per);
            bool risk = per != null && _series.Any(s => s.Risk && per.ContainsKey(s.Name));

            Color back = !inMonth ? Theme.Panel : Theme.Surface;
            if (risk) back = Theme.IsDark ? Color.FromArgb(78, 66, 30) : Color.FromArgb(255, 244, 204);
            if (_hoverDay == day && per != null)
                back = Theme.IsDark ? Color.FromArgb(60, 68, 86) : Color.FromArgb(226, 236, 250);
            using (var b = new SolidBrush(back)) g.FillRectangle(b, r);
            g.DrawRectangle(gridPen, r.Left, r.Top, r.Width - 1, r.Height - 1);

            // Day number (today ringed in the link colour).
            Color numColor = inMonth ? Theme.Text : Theme.Subtle;
            string num = day.Day.ToString(CultureInfo.CurrentCulture);
            var numSize = TextRenderer.MeasureText(g, num, _bold);
            var numPt = new Point(r.Left + 5, r.Top + 3);
            if (isToday)
            {
                using var p = new Pen(Theme.Link, 2f);
                g.DrawRectangle(p, r.Left + 1, r.Top + 1, r.Width - 3, r.Height - 3);
                numColor = Theme.Link;
            }
            TextRenderer.DrawText(g, num, _bold, numPt, numColor);

            if (per == null) return;

            // Total, top-right.
            int total = per.Values.Sum();
            if (per.Count > 1)
            {
                string t = $"{total}";
                var ts = TextRenderer.MeasureText(g, t, _font);
                TextRenderer.DrawText(g, t, _font, new Point(r.Right - ts.Width - 4, r.Top + 3), Theme.Subtle);
            }

            // One "● 3 Wake" line per series; when they don't all fit, a compact "●3 ●2" row instead.
            var present = _series.Where(s => per.ContainsKey(s.Name)).ToList();
            int lineH = _font.Height;
            int y = numPt.Y + numSize.Height + 1;
            int avail = r.Bottom - y - 2;
            int sw = Math.Max(7, lineH - 7);
            Color txt = inMonth ? Theme.Text : Theme.Subtle;

            bool fullFits = present.Count * lineH <= avail && r.Width >= 70;
            if (fullFits)
            {
                foreach (var s in present)
                {
                    using (var b = new SolidBrush(s.Color))
                        g.FillEllipse(b, r.Left + 6, y + (lineH - sw) / 2, sw, sw);
                    string line = $"{per[s.Name]} {s.Name}";
                    var lr = new Rectangle(r.Left + 6 + sw + 4, y, r.Right - (r.Left + 6 + sw + 4) - 2, lineH);
                    TextRenderer.DrawText(g, line, _font, lr, txt, TextFormatFlags.EndEllipsis | TextFormatFlags.NoPadding);
                    y += lineH;
                }
                return;
            }

            // Compact: wrap "●n" chips across the cell.
            int x = r.Left + 5;
            foreach (var s in present)
            {
                string n = per[s.Name].ToString(CultureInfo.CurrentCulture);
                int w = sw + 2 + TextRenderer.MeasureText(g, n, _font, Size.Empty, TextFormatFlags.NoPadding).Width + 6;
                if (x + w > r.Right - 2 && x > r.Left + 5) { x = r.Left + 5; y += lineH; }
                if (y + lineH > r.Bottom) break;
                using (var b = new SolidBrush(s.Color))
                    g.FillEllipse(b, x, y + (lineH - sw) / 2, sw, sw);
                TextRenderer.DrawText(g, n, _font, new Point(x + sw + 2, y), txt, TextFormatFlags.NoPadding);
                x += w;
            }
        }

        // ---- Interaction ------------------------------------------------------------- //

        protected override void OnMouseMove(MouseEventArgs e)
        {
            base.OnMouseMove(e);
            var day = DayAt(e.Location);
            if (day == _hoverDay) return;
            _hoverDay = day;
            bool has = day is { } d && _buckets.ContainsKey(d);
            Cursor = has ? Cursors.Hand : Cursors.Default;
            _tip.SetToolTip(this, day is { } dd ? TipFor(dd) : "");
            Invalidate();
        }

        protected override void OnMouseLeave(EventArgs e)
        {
            base.OnMouseLeave(e);
            if (_hoverDay == null) return;
            _hoverDay = null;
            _tip.SetToolTip(this, "");
            Invalidate();
        }

        protected override void OnMouseClick(MouseEventArgs e)
        {
            base.OnMouseClick(e);
            Focus();
            if (e.Button != MouseButtons.Left) return;
            if (DayAt(e.Location) is { } d && _buckets.ContainsKey(d)) DayActivated?.Invoke(d);
        }

        protected override void OnMouseWheel(MouseEventArgs e)
        {
            base.OnMouseWheel(e);
            ShowMonth(_month.AddMonths(e.Delta > 0 ? -1 : 1));
        }

        protected override bool IsInputKey(Keys keyData)
            => keyData is Keys.PageUp or Keys.PageDown or Keys.Home || base.IsInputKey(keyData);

        protected override void OnKeyDown(KeyEventArgs e)
        {
            base.OnKeyDown(e);
            switch (e.KeyCode)
            {
                case Keys.PageUp: ShowMonth(_month.AddMonths(-1)); e.Handled = true; break;
                case Keys.PageDown: ShowMonth(_month.AddMonths(1)); e.Handled = true; break;
                case Keys.Home: ShowMonth(DateTime.Today); e.Handled = true; break;
            }
        }

        private string TipFor(DateTime day)
        {
            string head = day.ToString("dddd d MMMM yyyy", CultureInfo.CurrentCulture);
            if (!_buckets.TryGetValue(day, out var per)) return head + "\nNothing recorded";
            var lines = _series.Where(s => per.ContainsKey(s.Name)).Select(s => $"  {per[s.Name]}  {s.Name}");
            return head + "\n" + string.Join("\n", lines) + "\n\nClick to list this day's items";
        }
    }
}
