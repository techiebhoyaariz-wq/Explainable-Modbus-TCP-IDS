
import csv  # The CSV library is added!
import ast

write_counts = {}  # Create empty dictionary
write_alerts = []  # Store suspicious register-write events

expected_values = {
    ("185.175.0.5", "35"): 8
}

with open('modbus_records.csv', mode='r', newline='', encoding='utf-8') as file:
    csv_reader = csv.DictReader(file)

    for row in csv_reader:  # Examine each decoded request
        function_code = row['FunctionCode']

        if function_code == '0x6' or function_code == '0x10':

            source_ip = row["src_ip"]  # Device sending request
            destination_ip = row["dst_ip"]  # Device receiving the write

            timestamp = float(row["timestamp"])  # Preserve fractional seconds
            time_window = int(timestamp / 1)  # Group writes into 1-second windows

            if function_code == "0x6":
                target_address = row["Target_Address"]
                register_value = row["Register_Value"]

            elif function_code == "0x10":
                target_address = row["Start_Address"]
                payload_values = row["PayloadValues"]

            key = (source_ip, destination_ip, target_address, time_window)  # Identify the specific device, register and second
            #Note this is the Tuple that contains 4 Values! Having tuple allows python to count writes separately for each Source, Destination,Register

            if key not in write_counts:
                write_counts[key] = 0  # Start counting this combination, if the Same Combination appears you COUNT IT

            write_counts[key] = write_counts[key] + 1  # Add 1 for each matching write

            if function_code == "0x6":

                value_key = (destination_ip, target_address)  #First the Industrial Device and R Register being Written too

                if value_key in expected_values:
                    expected_value = expected_values[value_key] #Expected values, they are looked up

                    if int(register_value) != expected_value:  #Over here, We want to detect if "industrial device" receives an unusual value that could indicate an attack
                        print("Unexpected write value:", register_value)  #compare actual WRITTEN value against what is expected and print warning if differ

                        alert = {
                            "timestamp": timestamp,
                            "source_ip": source_ip,
                            "destination_ip": destination_ip,
                            "target_address": target_address,
                            "actual_value": register_value,
                            "expected_value": expected_value,
                            "reason": "Register value differs from expected value"
                        }

                        write_alerts.append(alert)  # Save the evidence for EACH unexpected write

            elif function_code == "0x10":

                values = ast.literal_eval(payload_values)

                for i in range(len(values)):
                    register_value = values[i]
                    register_address = int(target_address) + i

                    print(register_value)
                    print(register_address)

                    value_key = (destination_ip, str(register_address))

                    if value_key in expected_values:
                        expected_value = expected_values[value_key]

                        if register_value != expected_value:
                            print("Unexpected FC16 write")

                            alert = {
                                "timestamp": timestamp,
                                "source_ip": source_ip,
                                "destination_ip": destination_ip,
                                "target_address": str(register_address),
                                "actual_value": register_value,
                                "expected_value": expected_value,
                                "reason": "Unexpected FC16 register value"
                            }

                            write_alerts.append(alert)


for key, count in write_counts.items():
    if count >= 3:
        source_ip, destination_ip, target_address, time_window = key

        alert = {
            "timestamp": time_window,
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "target_address": target_address,
            "actual_value": "",
            "expected_value": "",
            "reason": "Repeated register writes"
        }

        write_alerts.append(alert)


print("Highest writes in one second:", max(write_counts.values(), default=0))
print("Total writes:", sum(write_counts.values()))  #standard number of writes counted
print("Total IDS write alerts:", len(write_alerts))


fc6_alerts = 0
fc16_alerts = 0
frequency_alerts = 0

for alert in write_alerts:
    if alert["reason"] == "Register value differs from expected value":
        fc6_alerts = fc6_alerts + 1

    elif alert["reason"] == "Unexpected FC16 register value":
        fc16_alerts = fc16_alerts + 1

    elif alert["reason"] == "Repeated register writes":
        frequency_alerts = frequency_alerts + 1

print(fc6_alerts)
print(fc16_alerts)
print(frequency_alerts)


with open("write_alerts.csv", "w", newline="") as file:
    fieldnames = [
        "timestamp", "source_ip", "destination_ip",
        "target_address", "actual_value", "expected_value", "reason"
    ]

    writer = csv.DictWriter(file, fieldnames=fieldnames)
    writer.writeheader()
    writer.writerows(write_alerts)

print("Write alerts saved:", len(write_alerts))





























