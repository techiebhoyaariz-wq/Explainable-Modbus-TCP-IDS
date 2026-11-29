"""Cut a small demo PCAP out of a big capture, around alerts found in a full run.

Standard library only. It copies packets byte-for-byte (nothing is generated or edited);
it only keeps packets whose timestamp falls inside chosen time windows.

    python3 scripts/make_demo_pcap.py BIG.pcap OUT.pcap \
        --alerts full/alerts/x_LEN_raw.csv full/alerts/x_W0_raw.csv --max-per-file 6 --pad 5

Each alert gives a window [trigger_start - pad, trigger_end + pad]; overlapping windows are
merged. Classic .pcap is read directly; .pcapng needs Scapy.
"""
import argparse
import csv
import struct
import sys

MAGIC = {  # magic bytes -> (struct endianness, timestamp divisor)
    b"\xd4\xc3\xb2\xa1": ("<", 1e6), b"\xa1\xb2\xc3\xd4": (">", 1e6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e9), b"\xa1\xb2\x3c\x4d": (">", 1e9),
}


def windows_from_alerts(paths, pad, max_per_file):
    wins = []
    for p in paths:
        with open(p, newline="", encoding="utf-8") as f:
            text = f.read()
        rows = list(csv.DictReader(text.splitlines())) if text.strip() else []
        rows.sort(key=lambda r: float(r["trigger_start_ts"]))
        for r in rows[:max_per_file]:
            wins.append((float(r["trigger_start_ts"]) - pad, float(r["trigger_end_ts"]) + pad))
    wins.sort()
    merged = []
    for a, b in wins:
        if merged and a <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], b)
        else:
            merged.append([a, b])
    return merged


def cut(src, dst, wins):
    kept = total = 0
    with open(src, "rb") as fi, open(dst, "wb") as fo:
        gh = fi.read(24)
        if gh[:4] not in MAGIC:
            fo.close()
            return cut_with_scapy(src, dst, wins)
        end, div = MAGIC[gh[:4]]
        fo.write(gh)
        i = 0
        while True:
            ph = fi.read(16)
            if len(ph) < 16:
                break
            sec, frac, incl, _orig = struct.unpack(end + "IIII", ph)
            data = fi.read(incl)
            total += 1
            t = sec + frac / div
            while i < len(wins) and t > wins[i][1]:
                i += 1                      # packets are in time order; move to next window
            if i == len(wins):
                break
            if t >= wins[i][0]:
                fo.write(ph + data)
                kept += 1
    return kept, total


def cut_with_scapy(src, dst, wins):
    """Fallback for pcapng files: needs Scapy (installed by setup.sh)."""
    try:
        import logging
        logging.getLogger("scapy.runtime").setLevel(logging.ERROR)   # hide harmless warnings
        from scapy.utils import PcapReader, PcapWriter
    except ImportError:
        sys.exit(f"{src} is not a classic pcap file; reading it needs Scapy (run ./setup.sh)")
    kept = total = i = 0
    with PcapReader(src) as rd:
        w = PcapWriter(dst, linktype=getattr(rd, "linktype", 1) or 1, sync=False)
        for p in rd:
            total += 1
            t = float(p.time)
            while i < len(wins) and t > wins[i][1]:
                i += 1
            if i == len(wins):
                break
            if t >= wins[i][0]:
                w.write(p)
                kept += 1
        w.close()
    return kept, total


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap")
    ap.add_argument("out")
    ap.add_argument("--alerts", nargs="+", required=True)
    ap.add_argument("--pad", type=float, default=5.0)
    ap.add_argument("--max-per-file", type=int, default=6)
    a = ap.parse_args(argv)
    wins = windows_from_alerts(a.alerts, a.pad, a.max_per_file)
    if not wins:
        sys.exit("The alert files contain no alerts, so there is nothing to cut around.")
    kept, seen = cut(a.pcap, a.out, wins)
    span = sum(b - x for x, b in wins)
    print(f"kept {kept:,} packets in {len(wins)} time window(s), {span:.0f} s in total "
          f"(read {seen:,} packets) -> {a.out}")


if __name__ == "__main__":
    main()
