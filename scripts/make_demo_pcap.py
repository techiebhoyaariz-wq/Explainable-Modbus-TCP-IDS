import argparse
import csv
import struct
import sys


# cuts a small demo PCAP out of a big one, keeping only the packets around some alerts
#   python3 scripts/make_demo_pcap.py BIG.pcap OUT.pcap --alerts run/x_LEN_raw.csv run/x_W0_raw.csv --pad 5
# packets are copied exactly as they are, nothing is changed


def windows(alert_files, pad, max_per_file):
    # a window from `pad` seconds before each alert to `pad` seconds after it
    wins = []
    for p in alert_files:
        with open(p, newline="") as f:
            text = f.read()
        rows = list(csv.DictReader(text.splitlines())) if text.strip() else []
        rows.sort(key=lambda r: float(r["trigger_start_ts"]))

        for r in rows[:max_per_file]:
            wins.append((float(r["trigger_start_ts"]) - pad, float(r["trigger_end_ts"]) + pad))

    # join windows that overlap
    wins.sort()
    merged = []
    for a, b in wins:
        if merged and a <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], b)
        else:
            merged.append([a, b])
    return merged


def cut(src, dst, wins):
    kept = 0
    with open(src, "rb") as fi, open(dst, "wb") as fo:
        header = fi.read(24)

        # first 4 bytes say the byte order and if times are in micro or nano seconds
        if header[:4] == b"\xd4\xc3\xb2\xa1":
            order, div = "<", 1e6
        elif header[:4] == b"\xa1\xb2\xc3\xd4":
            order, div = ">", 1e6
        elif header[:4] == b"\x4d\x3c\xb2\xa1":
            order, div = "<", 1e9
        elif header[:4] == b"\xa1\xb2\x3c\x4d":
            order, div = ">", 1e9
        else:
            sys.exit(f"{src} isn't a normal .pcap file")
        fo.write(header)

        i = 0
        while True:
            packet_header = fi.read(16)
            if len(packet_header) < 16:
                break
            sec, frac, length, _ = struct.unpack(order + "IIII", packet_header)
            data = fi.read(length)
            t = sec + frac / div

            # packets are in time order, so move on to the next window when this one is over
            while i < len(wins) and t > wins[i][1]:
                i += 1
            if i == len(wins):
                break

            if t >= wins[i][0]:
                fo.write(packet_header + data)
                kept += 1

    return kept


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap")
    ap.add_argument("out")
    ap.add_argument("--alerts", nargs="+", required=True)
    ap.add_argument("--pad", type=float, default=5.0)
    ap.add_argument("--max-per-file", type=int, default=6)
    a = ap.parse_args()

    wins = windows(a.alerts, a.pad, a.max_per_file)
    if not wins:
        sys.exit("no alerts in those files, nothing to cut around")

    kept = cut(a.pcap, a.out, wins)
    print(f"kept {kept} packets in {len(wins)} windows -> {a.out}")


if __name__ == "__main__":
    main()
