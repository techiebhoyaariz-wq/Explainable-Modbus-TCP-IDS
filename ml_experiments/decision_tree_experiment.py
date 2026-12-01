import csv

# open the csv file
f = open("modbus_records.csv", "r")
reader = csv.reader(f)
header = next(reader)  

# group rows by window
data = {}

for row in reader:
    # timestamp is col 0, src_ip is 1, dst_ip is 2, FunctionCode is 3 (assuming order)
    ts = float(row[0])
    win = int(ts * 10)
    src = row[1]
    dst = row[2]

    # make a string key instead of tuple
    k = src + "_" + dst + "_" + str(win)

    if k not in data:
        data[k] = []
    data[k].append(row)

f.close()

# count reads and writes
out_file = open("ml_features.csv", "w", newline="")
writer = csv.writer(out_file)
writer.writerow([
    "source_ip",
    "destination_ip",
    "window",
    "request_count",
    "write_count",
    "read_count",
])

count = 0
for k in data:
    reqs = data[k]
    parts = k.split("_")
    src = parts[0]
    dst = parts[1]
    win = parts[2]

    total = len(reqs)
    writes = 0
    reads = 0

    for r in reqs:
        fc = r[7]
        if fc == "0x5" or fc == "0x6" or fc == "0xf" or fc == "0x10":
            writes = writes + 1
        elif fc in ("0x1", "0x2", "0x3", "0x4"):
            reads = reads + 1

    writer.writerow([src, dst, win, total, writes, reads])
    count += 1

out_file.close()
print("Done! Total windows:", count)