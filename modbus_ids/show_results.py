import argparse
import csv
import sys


# prints the results in metrics.csv for one capture (or all of them)
#   python3 modbus_ids/show_results.py --metrics results/metrics.csv --capture compromised_scada


def number(v, places=3):
    if v is None or v.strip() == "":
        return "-"
    f = float(v)
    if f.is_integer() and places == 0:
        return str(int(f))
    return f"{f:.{places}f}"


def show(rows, capture):
    print()
    print(f"{capture}")

    for experiment, codes in [("E1 flooding", ("L0", "L1", "L2")),
                              ("E2 writes", ("W0", "W1")),
                              ("malformed length", ("LEN",))]:

        mine = [r for r in rows if r["detector"].split("@")[0] in codes]
        if not mine:
            continue

        print()
        print(f"  {experiment}")
        print(f"  {'detector':<10} {'TP':>6} {'FP':>6} {'FN':>6} {'TN':>9} {'precision':>10} {'recall':>8}"
              f" {'episodes':>10} {'alerts':>7}")

        for r in mine:
            episodes = "-"
            if r.get("episodes_observed", "").strip():
                episodes = number(r["episodes_detected"], 0) + "/" + number(r["episodes_observed"], 0)

            print(f"  {r['detector']:<10} {number(r['TP'], 0):>6} {number(r['FP'], 0):>6} {number(r['FN'], 0):>6}"
                  f" {number(r['TN'], 0):>9} {number(r['precision']):>10} {number(r['recall']):>8}"
                  f" {episodes:>10} {number(r['raw_alerts'], 0):>7}")

    print()
    print("  TP/FP/FN/TN are 1 second intervals. episodes = caught / in the capture.")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--metrics", default="results/metrics.csv")
    ap.add_argument("--capture", help="leave out to show every capture")
    a = ap.parse_args()

    with open(a.metrics, newline="") as f:
        rows = list(csv.DictReader(f))

    captures = list(dict.fromkeys(r["capture"] for r in rows))     # keeps the order from the file
    if a.capture:
        if a.capture not in captures:
            sys.exit(f"no capture called {a.capture} (there is {', '.join(captures)})")
        captures = [a.capture]

    for cap in captures:
        show([r for r in rows if r["capture"] == cap], cap)


if __name__ == "__main__":
    main()
