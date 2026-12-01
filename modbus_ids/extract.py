import csv
import hashlib
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone

from scapy.all import PcapReader, IP, TCP


MAX_MBAP_LEN = 254      # biggest length field the Modbus spec allows
READS = {1, 2, 3, 4}
SINGLE_WRITES = {5, 6}
MULTI_WRITES = {15, 16}

PACKET_FIELDS = ["frame", "ts", "src", "dst", "sport", "dport", "tcp_flags", "payload_len"]

FIELDS = ["frame", "ts", "ts_utc", "src", "dst", "sport", "dport", "stream", "direction",
          "tcp_seq", "tcp_payload_len", "msg_in_segment", "trans_id", "proto_id", "mbap_len",
          "unit_id", "func_code", "is_exception", "exception_code", "address", "quantity",
          "value", "byte_count", "flags"]


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def utc(ts):
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")


def parse_two_bytes(data, pos):
    firstByte = data[pos]
    second_byte = data[pos + 1]
    number = firstByte * 256
    number = number + second_byte
    return number


def decode_pdu(functionCode, data, is_request):
    # reads the fields that come after the function code
    record = {"is_exception": 0}
    flags = []
    expected_length = None

    if functionCode & 0x80:     # exception response, top bit is set
        record["is_exception"] = 1
        if len(data) >= 1:
            record["exception_code"] = data[0]
        if len(data) != 1:
            flags.append("pdu_len_unexpected")
        return record, flags

    if is_request:
        if functionCode in READS:
            expected_length = 4
            if len(data) >= 4:
                record["address"] = parse_two_bytes(data, 0)
                record["quantity"] = parse_two_bytes(data, 2)

        elif functionCode in SINGLE_WRITES:
            expected_length = 4
            if len(data) >= 4:
                record["address"] = parse_two_bytes(data, 0)
                record["value"] = parse_two_bytes(data, 2)

        elif functionCode in MULTI_WRITES:
            expected_length = 5
            if len(data) >= 5:
                record["address"] = parse_two_bytes(data, 0)
                record["quantity"] = parse_two_bytes(data, 2)
                record["byte_count"] = data[4]
                expected_length = 5 + data[4]

                # FC15 packs 8 coils into a byte, FC16 is 2 bytes per register
                count_expected = ((record["quantity"] + 7) // 8 if functionCode == 15
                                  else record["quantity"] * 2)
                if data[4] != count_expected:
                    flags.append("pdu_len_mismatch")
        else:
            flags.append("fc_not_decoded")

    else:
        if functionCode in READS:
            expected_length = 1
            if len(data) >= 1:
                record["byte_count"] = data[0]
                expected_length = 1 + data[0]

        elif functionCode in SINGLE_WRITES:
            expected_length = 4
            if len(data) >= 4:
                record["address"] = parse_two_bytes(data, 0)
                record["value"] = parse_two_bytes(data, 2)

        elif functionCode in MULTI_WRITES:
            expected_length = 4
            if len(data) >= 4:
                record["address"] = parse_two_bytes(data, 0)
                record["quantity"] = parse_two_bytes(data, 2)
        else:
            flags.append("fc_not_decoded")

    if expected_length is not None and len(data) != expected_length:
        flags.append("pdu_len_mismatch")

    return record, flags


def process_modbus_packet(raw_data, is_request=True):
    # one complete Modbus message -> dict with the same field names as the CSV
    if len(raw_data) < 8:
        return None

    transaction_id = parse_two_bytes(raw_data, 0)
    protocolID = parse_two_bytes(raw_data, 2)
    message_length = parse_two_bytes(raw_data, 4)
    unit_id = raw_data[6]
    functionCode = raw_data[7]

    if message_length < 2 or len(raw_data) != message_length + 6:
        return None

    my_record = {
        "trans_id": transaction_id,
        "proto_id": protocolID,
        "mbap_len": message_length,
        "unit_id": unit_id,
        "func_code": functionCode,
    }

    decoded, flags = decode_pdu(functionCode, raw_data[8:], is_request)
    my_record.update(decoded)

    if protocolID != 0:
        flags.insert(0, "proto_id_nonzero")
    my_record["flags"] = ";".join(flags)

    return my_record


class Direction:
    # bytes from one side of a TCP connection that are waiting for the rest of a message
    def __init__(self):
        self.next_seq = None
        self.buf = b""
        self.buf_meta = None    # frame, time etc of the packet the buffer started in


def extract(pcap, out_prefix, port=502, write_packets=True, quiet=False):
    t0 = time.time()

    c = Counter()           # packet counts
    m = Counter()           # message counts
    flags_c = Counter()
    fc_req, fc_resp = Counter(), Counter()
    dirs = defaultdict(Direction)
    streams = {}

    out_csv = open(out_prefix + "_messages.csv", "w", newline="")
    w = csv.DictWriter(out_csv, fieldnames=FIELDS)
    w.writeheader()

    pk_csv = open(out_prefix + "_packets.csv", "w", newline="") if write_packets else None
    pw = csv.writer(pk_csv) if pk_csv else None
    if pw:
        pw.writerow(PACKET_FIELDS)

    cur = [0]       # current frame number, so I can tell when a message was split over packets

    def emit(row, fc, is_req):
        # saves one decoded message
        m["decoded_messages"] += 1

        if row.get("frame") not in (None, cur[0]) and not row.get("flags"):
            m["messages_joined_across_segments"] += 1
        if row.get("msg_in_segment") not in (None, "", 0):
            m["extra_messages_in_same_segment"] += 1

        m["requests" if is_req else "responses"] += 1
        (fc_req if is_req else fc_resp)[fc] += 1

        for f in row.get("flags", "").split(";"):
            if f:
                flags_c[f] += 1

        w.writerow(row)

    def drain(dstate, is_req, base_row, next_payload_peek=None):
        # takes every complete Modbus message out of the buffer
        idx = 0

        while True:
            buf = dstate.buf
            if len(buf) < 8:
                return idx

            tid = parse_two_bytes(buf, 0)
            pid = parse_two_bytes(buf, 2)
            length = parse_two_bytes(buf, 4)
            unit = buf[6]
            fc = buf[7]

            row = dict(base_row)
            row.update(trans_id=tid, proto_id=pid, mbap_len=length, unit_id=unit, func_code=fc,
                       msg_in_segment=idx)

            fl = []
            if pid != 0:
                fl.append("proto_id_nonzero")

            if length < 2 or length > MAX_MBAP_LEN:
                # length field is impossible, so I can't find where the next message starts
                fl.append("mbap_len_invalid")
                row["flags"] = ";".join(fl)
                m["undecodable_bytes_discarded"] += len(buf)
                emit(row, fc, is_req)
                dstate.buf = b""
                return idx + 1

            end = 6 + length
            if end > len(buf):
                if next_payload_peek is None:
                    return idx      # wait for more bytes

                # if the next packet already starts a new message, this one was too short
                nxt = next_payload_peek
                looks_new = len(nxt) >= 8 and nxt[2:4] == b"\x00\x00" and \
                    2 <= parse_two_bytes(nxt, 4) <= MAX_MBAP_LEN

                if looks_new:
                    fl.append("mbap_len_exceeds_data")
                    pd_, f2 = decode_pdu(fc, buf[8:], is_req)
                    row.update(pd_)
                    row["flags"] = ";".join(fl + f2)
                    emit(row, fc, is_req)
                    dstate.buf = b""
                    return idx + 1

                return idx

            parsed_output = process_modbus_packet(buf[:end], is_req)
            if parsed_output is not None:
                row.update(parsed_output)
            if fl:
                row["flags"] = ";".join(fl + ([row["flags"]] if row.get("flags") else []))

            emit(row, fc, is_req)
            dstate.buf = buf[end:]
            idx += 1

    def flush(ds, is_req, reason):
        # whatever is left in the buffer when a connection ends or a gap appears
        if not ds.buf:
            return
        buf = ds.buf

        if len(buf) >= 8:
            tid = parse_two_bytes(buf, 0)
            pid = parse_two_bytes(buf, 2)
            length = parse_two_bytes(buf, 4)
            unit = buf[6]
            fc = buf[7]

            row = dict(ds.buf_meta or {})
            row.update(trans_id=tid, proto_id=pid, mbap_len=length, unit_id=unit, func_code=fc,
                       msg_in_segment=0)
            pd_, f2 = decode_pdu(fc, buf[8:], is_req)
            row.update(pd_)

            # a message cut off by the end of the capture file isn't a malformed message
            if reason == "incomplete_at_end_of_capture":
                f2 = [f for f in f2 if f not in ("pdu_len_mismatch", "pdu_len_unexpected")]

            fl = ["proto_id_nonzero"] if pid != 0 else []
            if 6 + length > len(buf) and reason != "incomplete_at_end_of_capture":
                fl.append("mbap_len_exceeds_data")

            row["flags"] = ";".join(fl + [reason] + f2)
            m["flushed_incomplete_messages"] += 1
            emit(row, fc, is_req)
        else:
            m["leftover_fragments_under_8_bytes"] += 1
            m["undecodable_bytes_discarded"] += len(buf)

        ds.buf, ds.buf_meta = b"", None

    with PcapReader(pcap) as rd:
        frame = 0

        for p in rd:
            frame += 1
            cur[0] = frame
            c["total_packets"] += 1
            ts = float(p.time)

            if IP not in p:
                c["non_ipv4"] += 1
                continue
            c["ipv4"] += 1

            if TCP not in p:
                c["ipv4_non_tcp"] += 1
                continue
            c["tcp"] += 1

            ip, tcp = p[IP], p[TCP]
            if port not in (tcp.sport, tcp.dport):
                c["tcp_other_port"] += 1
                continue
            c["tcp_port_modbus"] += 1

            payload = bytes(tcp.payload)

            # ethernet padding can make the payload look longer than it is
            ip_payload_len = ip.len - ip.ihl * 4 - tcp.dataofs * 4
            if ip_payload_len < len(payload):
                payload = payload[:max(ip_payload_len, 0)]

            is_req = tcp.dport == port
            dkey = (ip.src, tcp.sport, ip.dst, tcp.dport)

            if pw:
                pw.writerow([frame, f"{ts:.6f}", ip.src, ip.dst, tcp.sport, tcp.dport,
                             int(tcp.flags), len(payload)])

            if int(tcp.flags) & 0x02:       # SYN, a new connection starts
                c["syn_packets"] += 1
                if dkey in dirs:
                    flush(dirs[dkey], is_req, "incomplete_at_connection_close")
                dirs[dkey].next_seq = (tcp.seq + 1) & 0xFFFFFFFF
                dirs[dkey].buf, dirs[dkey].buf_meta = b"", None

            if not payload:
                c["tcp_port_modbus_no_payload"] += 1
                if int(tcp.flags) & 0x05 and dkey in dirs:     # FIN or RST closes this side
                    flush(dirs[dkey], is_req, "incomplete_at_connection_close")
                    dirs[dkey].next_seq = None
                continue
            c["tcp_port_modbus_with_payload"] += 1

            sk = tuple(sorted([(ip.src, tcp.sport), (ip.dst, tcp.dport)]))
            if sk not in streams:
                streams[sk] = len(streams)

            ds = dirs[dkey]
            seq = tcp.seq
            plen = len(payload)

            base_row = dict(frame=frame, ts=f"{ts:.6f}", ts_utc=utc(ts), src=ip.src, dst=ip.dst,
                            sport=tcp.sport, dport=tcp.dport, stream=streams[sk],
                            direction="request" if is_req else "response",
                            tcp_seq=seq, tcp_payload_len=plen)

            if ds.next_seq is None:
                ds.next_seq = seq

            # where this packet sits compared to the bytes I already have
            diff = (seq - ds.next_seq) & 0xFFFFFFFF

            if diff == 0:
                pass        # exactly the next bytes

            elif diff >= 0x80000000:
                # starts before what I've seen: a retransmission or a partial overlap
                overlap_end = (seq + plen - ds.next_seq) & 0xFFFFFFFF
                if overlap_end == 0 or overlap_end >= 0x80000000:
                    c["retransmission_or_duplicate"] += 1
                    continue
                c["partial_overlap_trimmed"] += 1
                cut = plen - overlap_end
                payload, seq, plen = payload[cut:], ds.next_seq, overlap_end

            else:
                # bytes are missing from the capture, so drop the half message
                c["sequence_gap"] += 1
                flush(ds, is_req, "incomplete_before_sequence_gap")

            if ds.buf:
                drain(ds, is_req, ds.buf_meta, next_payload_peek=payload)

            if not ds.buf:
                ds.buf_meta = base_row
            ds.buf += payload
            ds.next_seq = (seq + plen) & 0xFFFFFFFF

            n = drain(ds, is_req, ds.buf_meta)
            if not ds.buf:
                ds.buf_meta = None
            elif n:
                ds.buf_meta = base_row      # leftover bytes started in this packet

            if int(tcp.flags) & 0x05:
                flush(ds, is_req, "incomplete_at_connection_close")
                ds.next_seq = None

    # end of the file: anything still waiting is incomplete
    cur[0] = None
    for dk, ds in dirs.items():
        flush(ds, dk[3] == port, "incomplete_at_end_of_capture")

    out_csv.close()
    if pk_csv:
        pk_csv.close()
    elapsed = time.time() - t0

    lines = [
        f"PCAP: {pcap}",
        f"SHA-256: {sha256(pcap)}",
        f"Packets: {c['total_packets']}",
        f"Modbus packets: {c['tcp_port_modbus']}",
        f"Messages: {m['decoded_messages']}",
        f"Requests: {m['requests']}",
        f"Responses: {m['responses']}",
        f"Incomplete messages: {m['flushed_incomplete_messages']}",
        f"Retransmissions: {c['retransmission_or_duplicate']}",
        f"Sequence gaps: {c['sequence_gap']}",
        f"Processing time: {elapsed:.1f}s",
    ]
    text = "\n".join(lines)

    with open(out_prefix + "_summary.txt", "w") as f:
        f.write(text + "\n")
    if not quiet:
        print(text)

    return text
