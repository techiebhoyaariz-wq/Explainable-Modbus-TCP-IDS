from __future__ import annotations

import argparse
import csv
import sys
from pathlib import Path

REQUIRED = {"capture", "detector", "category", "TP", "FP", "FN", "TN", "UNC", "precision", "recall", "f1"}
INT_FIELDS = ("TP", "FP", "FN", "TN", "UNC", "raw_alerts", "incidents")
RATE_FIELDS = ("precision", "recall", "f1")


def read_metrics(path: Path) -> list[dict[str, str]]:
    if not path.is_file():
        raise ValueError(f"Metrics file not found: {path}")
    try:
        with path.open("r", newline="", encoding="utf-8-sig") as handle:
            reader = csv.DictReader(handle)
            if not reader.fieldnames:
                raise ValueError("Metrics CSV is empty")
            missing = REQUIRED - set(reader.fieldnames)
            if missing:
                raise ValueError("Missing required CSV columns: " + ", ".join(sorted(missing)))
            rows = list(reader)
    except (OSError, UnicodeError, csv.Error) as exc:
        raise ValueError(f"Cannot read metrics CSV: {exc}") from exc
    if not rows:
        raise ValueError("Metrics CSV contains no results")
    return rows


def num(v: str | None, places: int = 3) -> str:
    if v is None or not str(v).strip():
        return "N/A"
    try:
        return f"{float(v):.{places}f}"
    except (ValueError, TypeError):
        return "N/A"


def count(v: str | None) -> str:
    if v is None or not str(v).strip():
        return "-"
    try:
        n = float(v)
        return f"{int(n):,}" if n.is_integer() else num(v, 2)
    except (ValueError, TypeError):
        return "-"


def episodes(row: dict[str, str]) -> str:
    detected, observed = row.get("episodes_detected"), row.get("episodes_observed")
    if not observed or not observed.strip():
        return "-"
    return f"{count(detected)}/{count(observed)}"


def render(rows: list[dict[str, str]], capture: str, stream) -> None:
    subset = [r for r in rows if r["capture"] == capture]
    if not subset:
        raise ValueError(f"Capture {capture!r} not found")

    print("\n" + "=" * 104, file=stream)
    print(" MODBUS IDS | EVALUATION RESULTS", file=stream)
    print(f" Capture: {capture}    Source: metrics.csv", file=stream)
    print("=" * 104, file=stream)

    def classify(row: dict[str, str]) -> str:
        code = row["detector"].split("@")[0]
        if code in {"L0", "L1", "L2"}:
            return "E1  FLOODING"
        if code in {"W0", "W1"}:
            return "E2  SUSPICIOUS WRITES"
        if code == "LEN":
            return "MALFORMED LENGTH"
        return "OTHER  " + (row.get("category") or "uncategorised").upper()

    groups: dict[str, list[dict[str, str]]] = {}
    for row in subset:
        groups.setdefault(classify(row), []).append(row)

    header = f"{'Detector':<13} {'TP':>6} {'FP':>6} {'FN':>6} {'TN':>10} {'UNC':>7} {'Prec.':>7} {'Recall':>7} {'F1':>7} {'Episodes':>11} {'Alerts':>7} {'Cases':>7}"
    for name, group in groups.items():
        print(f"\n {name}", file=stream)
        print("-" * 104, file=stream)
        print(header, file=stream)
        print("-" * 104, file=stream)
        for r in group:
            print(
                f"{r['detector']:<13} "
                f"{count(r['TP']):>6} {count(r['FP']):>6} {count(r['FN']):>6} "
                f"{count(r['TN']):>10} {count(r['UNC']):>7} "
                f"{num(r['precision']):>7} {num(r['recall']):>7} {num(r['f1']):>7} "
                f"{episodes(r):>11} {count(r.get('raw_alerts')):>7} {count(r.get('incidents')):>7}",
                file=stream,
            )
    print("\n TP=detected positive window | FP=false-alarm window | FN=missed positive window", file=stream)
    print(" TN=correct negative window | UNC=excluded uncertain window", file=stream)
    print(" Episodes=detected/observed attack events | Alerts=raw rule alerts | Cases=merged incidents", file=stream)
    print(" NOTE: Saved metrics are displayed as-is; this viewer does not validate ground-truth labels.\n", file=stream)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Display Modbus IDS metrics as clean terminal tables (read-only)")
    parser.add_argument("--metrics", type=Path, default=Path("results/metrics.csv"), help="Input metrics CSV")
    parser.add_argument("--capture", help="Capture name (omit to show all captures)")
    args = parser.parse_args(argv)
    try:
        rows = read_metrics(args.metrics)
        captures = list(dict.fromkeys(r["capture"] for r in rows))
        if args.capture and args.capture not in captures:
            raise ValueError(f"Unknown capture {args.capture!r}. Available: {', '.join(captures)}")
        for capture in ([args.capture] if args.capture else captures):
            render(rows, capture, sys.stdout)
        return 0
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
