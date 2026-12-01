import csv
import sys


# compares every value in a new metrics.csv with my saved one
#   python3 scripts/compare_metrics.py NEW.csv evidence/original_experiment/metrics.csv
# rows are matched on capture + detector, numbers have to be equal (to 9 decimal places)

SKIP = {"capture_note"}     # just a text note, not a result


def load(path):
    with open(path, newline="", encoding="utf-8-sig") as f:
        return {(r["capture"], r["detector"]): r for r in csv.DictReader(f)}


def same(a, b):
    if a == b:
        return True
    try:
        return abs(float(a) - float(b)) < 1e-9
    except ValueError:
        return False


def main(new_path, old_path):
    new, old = load(new_path), load(old_path)
    compared = differ = 0
    for key in sorted(set(new) | set(old)):
        if key not in new or key not in old:
            print(f"  missing row {key[0]} {key[1]} in {'new' if key not in new else 'saved'} results")
            differ += 1
            continue
        for col, old_val in old[key].items():
            if col in ("capture", "detector") or col in SKIP:
                continue
            new_val = new[key].get(col, "")
            compared += 1
            if not same(new_val, old_val):
                differ += 1
                if differ > 25:
                    continue        # don't flood the screen
                print(f"  {key[0]:18s} {key[1]:10s} {col:22s} now {new_val!s:>10}  saved {old_val!s:>10}")
    if differ > 25:
        print(f"  ... and {differ - 25} more differences")
    print(f"{compared - differ} of {compared} values match the saved results "
          f"({len(old)} rows: captures x detector settings)")
    return 0 if differ == 0 else 1


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: compare_metrics.py NEW.csv SAVED.csv")
    sys.exit(main(sys.argv[1], sys.argv[2]))
