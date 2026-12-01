"""The full-screen console (scripts/tui.py): grouping and replay order, no terminal needed."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts"))
import tui  # noqa: E402


def alert(i, t, sig, sev, src="10.0.0.1", dst="10.0.0.2", window=None, observed=None, expected=None):
    return {"timestamp": f"2023-03-26T10:00:{t:06.3f}+0000", "event_type": "alert",
            "src_ip": src, "dest_ip": dst,
            "alert": {"signature": sig, "severity": sev},
            "modbus_ids": {"alert_id": i, "window_s": window, "observed": observed,
                           "expected": expected, "unit": "Modbus requests"}}


def test_repeats_share_one_row_and_keep_the_peak():
    ev = [alert(1, 1.0, "MB-FLOOD-001 flood", 1, window=1, observed=9, expected=7),
          alert(2, 2.0, "MB-FLOOD-001 flood", 1, window=1, observed=35, expected=7),
          alert(3, 3.0, "MB-FLOOD-001 flood", 1, window=0.1, observed=8, expected=7),   # other window
          alert(4, 4.0, "MB-WRITE-000 write", 3, observed=1, expected="no writes")]
    con = tui.Console(ev, None, "t", speed=1, colour=False)
    con.finish()
    rows = {(k[0], k[1]): g for k, g in con.groups.items()}
    assert len(rows) == 3
    assert rows[("MB-FLOOD-001", 1)]["count"] == 2
    assert rows[("MB-FLOOD-001", 1)]["peak"] == 35
    assert rows[("MB-FLOOD-001", 1)]["last_id"] == 2
    assert con.by_sev() == {1: 3, 2: 0, 3: 1}


def test_replay_reveals_alerts_in_capture_order_and_counts_messages():
    ev = [alert(1, 5.0, "MB-LEN-001 bad", 2), alert(2, 1.0, "MB-WRITE-000 write", 3)]
    t0 = tui.ts_of(ev[1])
    msgs = [t0 - 0.5, t0, t0 + 1, t0 + 4]
    con = tui.Console(ev, msgs, "t", speed=1, colour=False)
    con.advance(1.2)                                  # 1.2 s of capture time
    assert con.n_ev == 1 and con.events[0]["modbus_ids"]["alert_id"] == 2
    assert con.inspected() == 2
    con.finish()
    assert con.n_ev == 2 and con.inspected() == 4


def test_frame_lines_never_exceed_the_terminal_width():
    ev = [alert(i, i, "GEN-DATA-RATE TCP data packet rate to Modbus port above benign maximum", 2,
                window=0.1, observed=33, expected=7) for i in range(1, 30)]
    con = tui.Console(ev, None, "t", speed=1, colour=True)
    con.finish()
    for width in (80, 100, 150):
        for line in con.frame(width, 40, live=False):
            assert tui.vlen(line) <= width
