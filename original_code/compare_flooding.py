


import csv
from scapy.all import PcapReader, IP, TCP   #Added these so them Protocol Layers can be Inspected!

pcap_file = "/home/mushtaq4/h-drive/Modbus Dataset/attack/compromised-ied/trust-scada-hmi/trust-scada-network-captures/veth3efd353-10.pcap"

tcp_counter = 0   #A Counter created starting from Zero 0
tcp_data_count = 0

tcp_windows = {}
data_windows = {}

for packet in PcapReader(pcap_file):  #Here the Packets from the SAVED Capture are being READ here... without loading WHOLE FILE INTO MEMORY One packet processed at a time
    if IP in packet and TCP in packet:
        layer = packet[TCP]

        if layer.dport == 502: #sport where came from and dport where sent to... or to accept packets in ANY Direction
            tcp_counter = tcp_counter + 1

            #Finding out which 0.1 second time window this packet belongs to
            packet_time = float(packet.time)
            window = int(packet_time / 0.1)

            source_ip = packet[IP].src
            destination_ip = packet[IP].dst

            #Same source and destination in the same time window
            key = (source_ip, destination_ip, window)

            if key not in tcp_windows:
                tcp_windows[key] = 0

            tcp_windows[key] = tcp_windows[key] + 1

            #Checking if the TCP packet actually contains any data
            payload = bytes(layer.payload)
            payload_length = len(payload)

            if payload_length > 0:
                tcp_data_count = tcp_data_count + 1

                if key not in data_windows:
                    data_windows[key] = 0

                data_windows[key] = data_windows[key] + 1


print("TCP Packets count", tcp_counter)
print("TCP packets containing data:", tcp_data_count)

print("TCP windows:", len(tcp_windows))
print("TCP data windows:", len(data_windows))

print("Highest TCP count:", max(tcp_windows.values(), default=0))
print("Highest data count:", max(data_windows.values(), default=0))




modbus_windows = {}

with open("modbus_records.csv") as file:
    rows = csv.DictReader(file)

    for record in rows:
        packet_time = float(record["timestamp"])
        window = int(packet_time / 0.1)

        #Getting the source and destination IP from each row in the CSV
        source_ip = record["src_ip"]
        destination_ip = record["dst_ip"]

        #Using the IPs and time window to group the Modbus requests
        key = (source_ip, destination_ip, window)

        if key not in modbus_windows:
            modbus_windows[key] = 0

        #Adding 1 each time another request belongs to the same group
        modbus_windows[key] = modbus_windows[key] + 1


#Note: csv.DictReader(file) reads each row using its column names.

#Example of what one CSV row contains:
#{
#    "timestamp": "1679825182.122025",
#    "src_ip": "185.175.0.2",
#    "dst_ip": "185.175.0.5"
#}
#Here We take the timestamp and calculate its 0.1-second window,


#I've grouped successfully decoded Modbus requests by source IP, destination IP and 0.1-second time windows, so I can compare their request frequency with the generic TCP counting methods."



tcp_alerts = 0

for count in tcp_windows.values():
    if count >= 3:
        tcp_alerts = tcp_alerts + 1

print(tcp_alerts)

#Next is Data_Windows so


data_alerts = 0 

for count in data_windows.values():
    if count >= 3:
        data_alerts = data_alerts + 1
print(data_alerts)



#And now the Modbus DECODED REQUESTS

modbus_alerts = 0

for count in modbus_windows.values():
    if count >= 3:
        modbus_alerts = modbus_alerts + 1

print(modbus_alerts)

















