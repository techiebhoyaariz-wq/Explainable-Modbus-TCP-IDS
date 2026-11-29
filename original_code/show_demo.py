import csv
from datetime import datetime, timezone
from collections import Counter

def load_csv(filename):
    with open(filename, newline="") as f:
        return list(csv.DictReader(f))

def utc_time(window):
    timestamp = int(window) / 10
    return datetime.fromtimestamp(
        timestamp, timezone.utc
    ).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


flooding = load_csv("flooding_alerts.csv")
writes = load_csv("write_alerts.csv")

THRESHOLD = 3
WINDOW = 0.1

print("=" * 65)
print("              MODBUS TCP INTRUSION DETECTION")
print("=" * 65)

print("\n[1] QUERY FLOODING DETECTOR")
print("-" * 65)

highest = max(
    (int(a["request_count"]) for a in flooding),
    default=0
)

print(f"Observation window     : {WINDOW} seconds")
print(f"Configured threshold   : {THRESHOLD} requests")
print(f"Highest alert count    : {highest}")
print(f"Total flooding alerts  : {len(flooding):,}")

print("\nSAMPLE FLOODING ALERTS")
print("-" * 65)
print(f"{'UTC Timestamp':<25} {'Source IP':<18} {'Requests':<8}")

for alert in flooding[:5]:
    print(
        f"{utc_time(alert['window']):<25} "
        f"{alert['source_ip']:<18} "
        f"{alert['request_count']:<8}"
    )

print("\n[2] SUSPICIOUS REGISTER-WRITE DETECTOR")
print("-" * 65)

reasons = Counter(a["reason"] for a in writes)

print(f"Total write alerts       : {len(writes)}")
print(
    "Unexpected FC6 values    :",
    reasons["Register value differs from expected value"]
)
print(
    "Unexpected FC16 values   :",
    reasons["Unexpected FC16 register value"]
)
print(
    "Repeated-write alerts    :",
    reasons["Repeated register writes"]
)

print("\nSAMPLE WRITE ALERTS")
print("-" * 65)

for alert in writes[:5]:
    print(
        f"Target: {alert['destination_ip']} | "
        f"Register: {alert['target_address']} | "
        f"Expected: {alert['expected_value']} | "
        f"Actual: {alert['actual_value']}"
    )

print("\n" + "=" * 65)
print("These are rule-triggered alerts, not confirmed attacks.")
print("=" * 65)