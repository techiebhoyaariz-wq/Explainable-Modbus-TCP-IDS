from scapy.all import PcapReader, IP, TCP

import csv #this will allow the Dictionary values to be written into CSV File


READ_COILS = 1
READ_HOLDING_REGISTERS = 3
WRITE_SINGLE_REGISTER = 6
WRITE_MULTIPLE_REGISTERS = 16

def parse_two_bytes(data, pos):
    firstByte = data[pos]
    second_byte = data[pos + 1]

    number = firstByte * 256
    number = number + second_byte

    return number

def process_modbus_packet(raw_data):

    if len(raw_data) < 8:
        return None

    transaction_id = parse_two_bytes(raw_data, 0)
    protocolID = parse_two_bytes(raw_data, 2)
    message_length = parse_two_bytes(raw_data, 4)
    unit_id = raw_data[6]
    functionCode = raw_data[7]

    if protocolID != 0:
        return None

    if message_length < 2:
        return None

    if len(raw_data) != message_length + 6:
        return None

    my_record = {}

    my_record["TxID"] = transaction_id
    my_record["Protocol"] = protocolID
    my_record["Length"] = message_length
    my_record["UnitID"] = unit_id
    my_record["FunctionCode"] = hex(functionCode)


    if functionCode == READ_COILS:

        if len(raw_data) != 12:
            return None

        address = parse_two_bytes(raw_data, 8)
        quantity = parse_two_bytes(raw_data, 10)

        if quantity < 1 or quantity > 2000:
            return None

        if address + quantity > 65536:
            return None

        my_record["Action"] = "Read Coils"
        my_record["Start_Address"] = address
        my_record["Quantity"] = quantity

        return my_record

    elif functionCode == READ_HOLDING_REGISTERS:



     if functionCode == READ_HOLDING_REGISTERS:

        if len(raw_data) != 12:
            return None

        address = parse_two_bytes(raw_data, 8)
        quantity = parse_two_bytes(raw_data, 10)

        if quantity < 1 or quantity > 125:
            return None

        if address + quantity > 65536:
            return None

        my_record["Action"] = "Read Holding Registers"
        my_record["Start_Address"] = address
        my_record["Quantity"] = quantity

        return my_record

    elif functionCode == WRITE_SINGLE_REGISTER:

        if len(raw_data) != 12:
            return None

        address = parse_two_bytes(raw_data, 8)
        val = parse_two_bytes(raw_data, 10)

        my_record["Action"] = "Write Single Register"
        my_record["Target_Address"] = address
        my_record["Register_Value"] = val

        return my_record

    elif functionCode == WRITE_MULTIPLE_REGISTERS:

        if len(raw_data) < 13:
            return None

        address = parse_two_bytes(raw_data, 8)
        quantity = parse_two_bytes(raw_data, 10)
        byteCount = raw_data[12]

        if quantity < 1 or quantity > 123:
            return None

        if address + quantity > 65536:
            return None

        if byteCount != quantity * 2:
            return None

        if len(raw_data) != 13 + byteCount:
            return None

        values = []
        pos = 13

        for i in range(quantity):
            tmp = parse_two_bytes(raw_data, pos)
            values.append(tmp)
            pos = pos + 2

        my_record["Action"] = "Write Multiple Registers"
        my_record["Start_Address"] = address
        my_record["Quantity"] = quantity
        my_record["ByteCount"] = byteCount
        my_record["PayloadValues"] = values

        return my_record

    else:
        return None

pcap_dataset_path = "/home/mushtaq4/h-drive/Modbus Dataset/attack/compromised-ied/trust-scada-hmi/trust-scada-network-captures/veth3efd353-10.pcap"

total_packets = 0
modbus_packets = 0
valid_requests = 0
records = []  #This here is what will store ALL of the Decoded Requests here, the requests that have been Decoded!
failed_packets = 0
empty_packets = 0

read_count = 0
singleWrite_count = 0
multiple_write_count = 0

print("Starting PCAP analysis...")

with PcapReader(pcap_dataset_path) as pcap_stream:

    for network_packet in pcap_stream:

        total_packets = total_packets + 1

        if IP not in network_packet:
            continue

        if TCP not in network_packet:
            continue

        if network_packet[TCP].dport != 502:
            continue

        modbus_packets = modbus_packets + 1

        tcp_payload = bytes(network_packet[TCP].payload)

        if len(tcp_payload) == 0:
            empty_packets = empty_packets + 1
            continue

        
        position = 0

        while position < len(tcp_payload):

            remaining = len(tcp_payload) - position

            if remaining < 7:
                failed_packets = failed_packets + 1
                break

            message_length = parse_two_bytes(tcp_payload, position + 4)
            message_size = 6 + message_length

            if message_length < 2 or remaining < message_size:
                failed_packets = failed_packets + 1
                break

            extracted = tcp_payload[position:position + message_size]
            parsed_output = process_modbus_packet(extracted)

            if parsed_output is None:
                failed_packets = failed_packets + 1
            else:
                valid_requests = valid_requests + 1

                parsed_output["timestamp"] = float(network_packet.time)
                parsed_output["src_ip"] = network_packet[IP].src
                parsed_output["dst_ip"] = network_packet[IP].dst

                records.append(parsed_output)

                if parsed_output["Action"] == "Read Holding Registers":
                    read_count = read_count + 1

                elif parsed_output["Action"] == "Write Single Register":
                    singleWrite_count = singleWrite_count + 1

                elif parsed_output["Action"] == "Write Multiple Registers":
                    multiple_write_count = multiple_write_count + 1

            position = position + message_size


print("Total packets:", total_packets)
print("TCP packets using destination port 502:", modbus_packets)
print("Decoded requests:", valid_requests)
print("Empty TCP payloads:", empty_packets)
print("Undecoded payloads:", failed_packets)

print("\nOperations found:")
print("Read Holding Registers:", read_count)
print("Write Single Register:", singleWrite_count)

print("Write Multiple Registers:", multiple_write_count)



fieldnames = [
    "timestamp", "src_ip", "dst_ip",
    "TxID", "Protocol", "Length", "UnitID",
    "FunctionCode", "Action", "Start_Address",
    "Target_Address", "Quantity", "Register_Value",
    "ByteCount", "PayloadValues"
]

with open("modbus_records.csv", "w", newline="") as file:
    writer = csv.DictWriter(file, fieldnames=fieldnames)
    writer.writeheader()
    writer.writerows(records)

print("Records saved:", len(records))


#Over here, each decoded fields are gonna be Saved over to the CSV, including different fields for the R Read and W Write Requests
