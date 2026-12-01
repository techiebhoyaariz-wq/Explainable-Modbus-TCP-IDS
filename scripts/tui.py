"""modbus-ids watch: a full-screen console that replays a saved detection run.

What you see
  * a pinned header: Modbus messages inspected, alerts by severity, sensor uptime,
    the capture's own clock and a progress bar
  * a grouped alert table that updates in place: one row per (rule, window, source,
    destination); repeats bump the COUNT, PEAK keeps the highest observed value, instead of adding a new line, the way a SOC
    console or Suricata's thresholding keeps a flood readable
  * the most recent individual alerts, with the ID to open in `modbus-ids show`

What it is, honestly
  A REPLAY. Detection already ran offline (`modbus-ids detect`) on a recorded PCAP.
  This screen walks the capture's timestamps forward and reveals each message and each
  alert at the moment it happened in the capture, so you can watch the attack unfold.
  Long idle gaps are fast-forwarded and that is shown on screen.

How it draws
  Only the standard library. It switches the terminal to its "alternate screen"
  (what `top` and `less` use), moves the cursor to the top-left and redraws every
  line ~10 times a second. When you quit, your normal terminal comes back and a
  summary is printed so it stays in the scrollback.

Keys: q quit · space pause · + faster · - slower
"""
import bisect
import csv
import json
import os
import re
import select
import shutil
import sys
import time
from datetime import datetime, timezone

ESC = "\033["
SEV_NAME = {1: "CRITICAL", 2: "MEDIUM", 3: "INFO"}
SEV_CODE = {1: "1;31", 2: "1;33", 3: "36"}          # red, yellow, cyan
GAP_S = 2.0                                          # capture seconds of silence worth skipping
FPS = 10
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def vlen(s):
    return len(ANSI.sub("", s))


# ----------------------------------------------------------------------------- data
def ts_of(e):
    return datetime.fromisoformat(e["timestamp"]).timestamp()


def load_messages(run_dir, root):
    """Timestamps of every Modbus message the detector inspected (sorted), or None."""
    try:
        run = json.load(open(os.path.join(run_dir, "run.json")))
        prefix = run["input_prefix"]
    except (OSError, ValueError, KeyError):
        return None, None
    path = prefix if os.path.isabs(prefix) else os.path.join(root, prefix)
    path += "_messages.csv"
    if not os.path.isfile(path):
        return None, None
    out = []
    with open(path, newline="") as f:
        r = csv.reader(f)
        col = next(r).index("ts")
        for row in r:
            try:
                out.append(float(row[col]))
            except (ValueError, IndexError):
                pass
    out.sort()
    return out, os.path.basename(prefix)


def group_key(e):
    al, mi = e.get("alert", {}), e.get("modbus_ids", {})
    w = mi.get("window_s")
    return (al.get("signature", "?").split(" ")[0], w, e.get("src_ip", "?"), e.get("dest_ip", "?"))


def evidence(e):
    mi = e.get("modbus_ids", {})
    if mi.get("observed") is None:
        return e.get("alert", {}).get("signature", "").partition(" ")[2]
    unit = mi.get("unit") or ""
    exp = mi.get("expected")
    txt = f"{mi['observed']} {unit}".strip()
    if mi.get("window_s"):
        txt += f" in {mi['window_s']:g} s"
    if isinstance(exp, (int, float)) or str(exp).isdigit():
        return f"{txt} (threshold {exp})"
    if exp and len(str(exp)) <= 16:
        return f"{txt} (expected {exp})"
    return txt


# ----------------------------------------------------------------------------- drawing helpers
class Pen:
    def __init__(self, colour):
        self.on = colour

    def __call__(self, code, s):
        return f"{ESC}{code}m{s}{ESC}0m" if self.on and code else s


def fit(s, w):
    s = str(s)
    return (s[: max(w - 1, 0)] + "…") if len(s) > w else s.ljust(w)


def hms(sec):
    sec = int(sec)
    return f"{sec // 3600:02d}:{sec % 3600 // 60:02d}:{sec % 60:02d}"


def clock(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3] if t else "-"


class Console:
    def __init__(self, events, msgs, title, speed, colour=True, show_src="latest"):
        self.events = sorted(events, key=ts_of)
        self.ev_t = [ts_of(e) for e in self.events]
        self.msgs = msgs
        self.title = title
        self.speed = speed
        self.show_src = show_src
        self.pen = Pen(colour)
        firsts = [x[0] for x in (self.msgs, self.ev_t) if x]
        lasts = [x[-1] for x in (self.msgs, self.ev_t) if x]
        self.t0, self.t1 = (min(firsts), max(lasts)) if firsts else (0, 0)
        self.t = self.t0 - 1e-6
        self.n_ev = 0                     # alerts revealed so far
        self.groups = {}                  # key -> dict
        self.skipped = 0.0
        self.paused = False
        self.started = time.monotonic()

    # ---- replay state
    def done(self):
        return self.t >= self.t1

    def advance(self, wall_dt):
        if self.paused or self.done():
            return
        t = self.t + wall_dt * self.speed
        nxt = self._next_after(self.t)
        if nxt is not None and nxt - self.t > GAP_S:      # nothing happens for a while: jump
            self.skipped += (nxt - 0.05) - self.t
            t = max(t, nxt - 0.05)
        self.t = min(t, self.t1)
        while self.n_ev < len(self.events) and self.ev_t[self.n_ev] <= self.t:
            self._add(self.events[self.n_ev])
            self.n_ev += 1

    def finish(self):
        self.t = self.t1
        while self.n_ev < len(self.events):
            self._add(self.events[self.n_ev])
            self.n_ev += 1

    def _next_after(self, t):
        c = []
        if self.msgs:
            i = bisect.bisect_right(self.msgs, t)
            if i < len(self.msgs):
                c.append(self.msgs[i])
        if self.n_ev < len(self.ev_t):
            c.append(self.ev_t[self.n_ev])
        return min(c) if c else None

    def _add(self, e):
        k = group_key(e)
        g = self.groups.get(k)
        mi = e.get("modbus_ids", {})
        if g is None:
            g = self.groups[k] = {"sev": e.get("alert", {}).get("severity", 3), "count": 0, "peak": None,
                                  "first": e["timestamp"], "sig": e.get("alert", {}).get("signature", "")}
        g["count"] += 1
        obs = mi.get("observed")
        if isinstance(obs, (int, float)) and (g["peak"] is None or obs > g["peak"]):
            g["peak"] = obs
        g["last"] = e["timestamp"]
        g["last_id"] = mi.get("alert_id")
        g["evidence"] = evidence(e)
        g["touched"] = time.monotonic()

    def inspected(self):
        return bisect.bisect_right(self.msgs, self.t) if self.msgs else None

    def by_sev(self):
        c = {1: 0, 2: 0, 3: 0}
        for e in self.events[: self.n_ev]:
            s = e.get("alert", {}).get("severity", 3)
            c[s] = c.get(s, 0) + 1
        return c

    # ---- rendering
    def frame(self, width, height, live=True):
        P, W = self.pen, max(width, 80)
        inner = W - 4
        lines = []

        def box_top(label):
            lab = f" {label} "
            return P("2", "╭─") + P("1", lab) + P("2", "─" * (W - 4 - len(lab)) + "─╮")

        def box_line(text, _ignored=None):
            pad = inner - vlen(text)
            if pad < 0:                                   # never let a line wrap
                text = fit(ANSI.sub("", text), inner)
                pad = 0
            return P("2", "│ ") + text + " " * pad + P("2", " │")

        def box_bottom():
            return P("2", "╰" + "─" * (W - 2) + "╯")

        # header
        state = "REPLAY COMPLETE" if self.done() else ("PAUSED" if self.paused else "REPLAY")
        lines.append(box_top(f"MODBUS-IDS  ·  {state}  ·  {self.title}"))
        n = self.inspected()
        tot = len(self.msgs) if self.msgs else None
        msg_txt = f"{n:,} / {tot:,}" if n is not None else "n/a"
        sev = self.by_sev()
        uptime = hms(time.monotonic() - self.started)
        a = f"Modbus msgs inspected {msg_txt}"
        b = f"Alerts {self.n_ev}"
        parts = [f"{sev[k]} {SEV_NAME[k].lower()}" for k in (1, 2, 3)]
        c = f"Uptime {uptime}"
        plain = f"{a}   {b} ( {' · '.join(parts)} )   {c}"
        rich = (f"{P('2', 'Modbus msgs inspected')} {P('1', msg_txt)}   {P('2', 'Alerts')} {P('1', self.n_ev)} ( "
                + " · ".join(P(SEV_CODE[k], f"{sev[k]} {SEV_NAME[k].lower()}") for k in (1, 2, 3))
                + f" )   {P('2', 'Uptime')} {P('1', uptime)}")
        lines.append(box_line(rich if len(plain) <= inner else P("1", fit(plain, inner)), min(len(plain), inner)))
        frac = 0 if self.t1 <= self.t0 else max(0.0, min(1.0, (self.t - self.t0) / (self.t1 - self.t0)))
        meta = f"capture clock {clock(max(self.t, self.t0))} UTC   speed {self.speed:g}x   idle skipped {hms(self.skipped)}"
        lines.append(box_line(P("2", fit(meta, inner)), min(len(meta), inner)))
        bar_w = inner - 7
        full = int(round(frac * bar_w))
        lines.append(box_line(P("32", "█" * full) + P("2", "░" * (bar_w - full)) + f" {frac * 100:5.1f}%", inner))
        lines.append(box_bottom())

        # grouped alert table
        flow_w = max([15] + [len(f"{k[2]} → {k[3]}") + 1 for k in self.groups])
        cols = [("SEV", 10), ("RULE", 19), ("SOURCE → DEST", flow_w), ("COUNT", 7), ("PEAK", 7),
                ("FIRST SEEN", 12), ("LAST SEEN", 12), ("ID", 6)]
        for drop in ("FIRST SEEN", "PEAK", "LAST SEEN"):  # narrow terminal: evidence matters more
            if inner - (sum(w for _, w in cols) + len(cols)) >= 34:
                break
            cols = [c for c in cols if c[0] != drop]
        names = {c[0] for c in cols}
        show_first = "FIRST SEEN" in names
        fixed = sum(w for _, w in cols) + len(cols)
        ev_w = max(inner - fixed, 10)
        cols.append(("LATEST EVIDENCE", ev_w))
        lines.append(box_top(f"ALERTS  ·  grouped by rule + flow  ·  {len(self.groups)} groups"))
        hdr = " ".join(fit(h, w) for h, w in cols)
        lines.append(box_line(P("1;4", fit(hdr, inner)), inner))
        groups = sorted(self.groups.items(), key=lambda kv: (kv[1]["sev"], kv[1]["last"]), reverse=False)
        groups.sort(key=lambda kv: (kv[1]["sev"], -ts_of({"timestamp": kv[1]["last"]})))
        recent_rows = 6
        room = max(height - len(lines) - 1 - (recent_rows + 3) - 2, 3)
        now = time.monotonic()
        shown = groups[:room]
        for (sig, win, src, dst), g in shown:
            rule = sig + (f" @{win:g}s" if win else "")
            hot = live and now - g["touched"] < 1.5
            cells = [
                P(SEV_CODE[g["sev"]], fit("● " + SEV_NAME[g["sev"]], 10)),
                P("1", fit(rule, 19)),
                fit(f"{src} → {dst}", flow_w),
                P("1;7" if hot else "1", fit(f"{g['count']:>5}", 7)),
                *([fit(f"{g['peak']:>6g}" if g["peak"] is not None else "     -", 7)] if "PEAK" in names else []),
                *([P("2", fit(g["first"][11:23], 12))] if show_first else []),
                *([fit(g["last"][11:23], 12)] if "LAST SEEN" in names else []),
                P("2", fit(f"#{g['last_id'] or 0:04d}", 6)),
                fit(g["evidence"], ev_w),
            ]
            lines.append(box_line(" ".join(cells), inner))
        if not shown:
            msg = "no alerts yet: watching traffic…" if not self.done() else "no alerts in this run"
            lines.append(box_line(P("2", fit(msg, inner)), inner))
        if len(groups) > len(shown):
            more = f"+ {len(groups) - len(shown)} more groups (make the window taller)"
            lines.append(box_line(P("2", fit(more, inner)), inner))
        lines.append(box_bottom())

        # recent individual alerts
        lines.append(box_top(f"MOST RECENT ALERTS  ·  open one with: ./modbus-ids show {self.show_src} <ID>"))
        recent = self.events[max(self.n_ev - recent_rows, 0): self.n_ev][::-1]
        for e in recent:
            al, mi = e.get("alert", {}), e.get("modbus_ids", {})
            s = al.get("severity", 3)
            head = f"#{int(mi.get('alert_id') or 0):04d}  {e['timestamp'][11:23]}  "
            tag = fit(SEV_NAME[s], 9)
            rest = f" {al.get('signature', '')}  {e.get('src_ip')} → {e.get('dest_ip')}"
            vis = len(head) + 9 + len(rest)
            txt = P("2", head) + P(SEV_CODE[s], tag) + fit(rest, max(inner - len(head) - 9, 1))
            lines.append(box_line(txt, min(vis, inner)))
        for _ in range(recent_rows - len(recent)):
            lines.append(box_line("", 0))
        lines.append(box_bottom())
        keys = ("q quit   space pause   + faster   - slower" if not self.done()
                else "replay complete · q to exit (a summary stays in your terminal)")
        lines.append(P("2", " " + keys))
        return lines[:max(height, 10)]

    def summary(self):
        """Plain grouped table for the scrollback after the console closes."""
        P = self.pen
        sev = self.by_sev()
        out = [P("1", f"{self.title}: ") + (f"{len(self.msgs):,} Modbus messages inspected, " if self.msgs else "")
               + f"{self.n_ev} alerts ("
               + ", ".join(P(SEV_CODE[k], f"{sev[k]} {SEV_NAME[k].lower()}") for k in (1, 2, 3)) + f") in {len(self.groups)} groups"]
        out.append(P("1;4", f"{'SEV':<10} {'RULE':<19} {'SOURCE → DEST':<31} {'COUNT':>5}  {'LAST ID':<7} LATEST EVIDENCE"))
        for (sig, win, src, dst), g in sorted(self.groups.items(), key=lambda kv: (kv[1]["sev"], kv[1]["first"])):
            rule = sig + (f" @{win:g}s" if win else "")
            out.append(P(SEV_CODE[g["sev"]], fit(SEV_NAME[g["sev"]], 10)) + " " + fit(rule, 19) + " "
                       + fit(f"{src} → {dst}", 31) + f" {g['count']:>5}  " + fit(f"#{g['last_id'] or 0:04d}", 7) + " "
                       + g["evidence"])
        out.append(P("2", f"full evidence for one alert:  ./modbus-ids show {self.show_src} <ID>"))
        return "\n".join(out)


# ----------------------------------------------------------------------------- terminal loop
def run(eve_path, run_dir, root, speed=5.0, once=False, read_eve=None, show_src="latest"):
    events = read_eve(eve_path)
    msgs, name = load_messages(run_dir, root) if run_dir else (None, None)
    title = name or os.path.basename(os.path.dirname(eve_path)) or eve_path
    interactive = sys.stdout.isatty() and sys.stdin.isatty() and not once and os.environ.get("TERM") != "dumb"
    colour = sys.stdout.isatty() and "NO_COLOR" not in os.environ
    con = Console(events, msgs, title, speed, colour, show_src)
    if not interactive:
        con.finish()
        print(con.summary())
        return 0

    import termios
    import tty
    fd = sys.stdin.fileno()
    saved = termios.tcgetattr(fd)
    out = sys.stdout
    try:
        tty.setcbreak(fd)
        out.write(f"{ESC}?1049h{ESC}?25l{ESC}2J")       # alternate screen, hide cursor, clear
        last = time.monotonic()
        while True:
            now = time.monotonic()
            con.advance(now - last)
            last = now
            size = shutil.get_terminal_size((120, 40))
            lines = con.frame(size.columns, size.lines)
            out.write(f"{ESC}H" + "\n".join(l + f"{ESC}K" for l in lines) + f"{ESC}J")
            out.flush()
            r, _, _ = select.select([sys.stdin], [], [], 1 / FPS)
            if r:
                ch = os.read(fd, 1).decode(errors="ignore")
                if ch in ("q", "Q"):
                    break
                if ch == " ":
                    con.paused = not con.paused
                elif ch in ("+", "="):
                    con.speed = min(con.speed * 2, 512)
                elif ch in ("-", "_"):
                    con.speed = max(con.speed / 2, 0.25)
    except KeyboardInterrupt:
        pass
    finally:
        out.write(f"{ESC}?25h{ESC}?1049l")                # cursor back, normal screen back
        out.flush()
        termios.tcsetattr(fd, termios.TCSADRAIN, saved)
    print(con.summary())
    return 0
