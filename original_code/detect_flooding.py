
import csv

counts = {}

with open("modbus_records.csv", "r", newline="") as file: #the CSV alerts containing the decoded requests from Parser contains TXID, functionCodes, sourceIP, DestIP, timestamp etc
    reader = csv.DictReader(file)

    for record in reader:
        timestamp = float(record["timestamp"])
        source_ip = record["src_ip"]

        timerwindow = int(timestamp / 0.1)      #Requests... sudden bursts within a Short Time Window... that is 0.1 Seconds and we raise alerts
        key = (source_ip, timerwindow)

        if key not in counts:
            counts[key] = 0

        counts[key] = counts[key] + 1



alerts = []

thresholds = 3   #A provisional threshold of 3 being used, if exceed, we raise an alert, but some IDS could generate high requests by default, not too low or too high

for key in counts:
    if counts[key] >= thresholds:
        alert = {                        #Explainable alerts are generated here
            "source_ip": key[0],
            "window": key[1],
            "request_count": counts[key],
            "reason": "Modbus request count reached the configured threshold"
        }

        alerts.append(alert)
        print(alert)

with open("flooding_alerts.csv", "w", newline="") as file:
    writer = csv.DictWriter(file, fieldnames=["source_ip", "window", "request_count", "reason"])
    writer.writeheader()
    writer.writerows(alerts)

highest_count = max(counts.values())
print("Highest counts", highest_count)
print("Alerts saved:", len(alerts))



#this here will count the "Decoded Modbus Requests" for each sourceIP within 0.1 seconds and then any window is printed out!
