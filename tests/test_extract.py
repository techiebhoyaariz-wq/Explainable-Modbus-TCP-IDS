import struct

import pandas as pd
from scapy.all import Ether, IP, TCP, Raw, wrpcap

from modbus_ids.extract import extract

C, S = "185.175.0.3", "185.175.0.4"


def adu(tid, fc, pdu, length=None, pid=0):
    L = length if length is not None else len(pdu) + 2
    return struct.pack(">HHHB", tid, pid, L, 1) + bytes([fc]) + pdu


def build(path):
    seq = {"c": 1000, "s": 5000}
    pk, t = [], [1700000000.0]

    def send(frm, payload, flags="PA", seqo=None, adv=True, sport=40000):
        t[0] += 0.01
        if frm == "c":
            p = Ether() / IP(src=C, dst=S) / TCP(sport=sport, dport=502, flags=flags, seq=seqo or seq["c"])
        else:
            p = Ether() / IP(src=S, dst=C) / TCP(sport=502, dport=sport, flags=flags, seq=seqo or seq["s"])
        if payload:
            p = p / Raw(payload)
        p.time = t[0]; pk.append(p)
        if adv:
            seq[frm] += len(payload)

    send("c", adu(1, 3, b"\x00\x0a\x00\x02")); send("s", adu(1, 3, b"\x04\x00\x01\x00\x02"))
    send("c", adu(2, 1, b"\x00\x00\x00\x08") + adu(3, 1, b"\x00\x08\x00\x08") + adu(4, 1, b"\x00\x10\x00\x08"))
    full = adu(5, 16, b"\x00\x64\x00\x02\x04\x00\x01\x00\x02"); send("c", full[:9]); send("c", full[9:])
    send("c", full[9:], seqo=seq["c"] - len(full[9:]), adv=False)          # retransmission
    send("c", adu(6, 3, b"\x00\x01\x00\x01", length=200)); send("c", adu(7, 3, b"\x00\x01\x00\x01"))
    send("c", adu(8, 3, b"\x00\x01\x00\x01", length=300))                  # impossible length
    send("s", adu(9, 0x83, b"\x02"))                                         # exception response
    send("c", adu(10, 5, b"\x00\x0d\xff\x00")); send("c", adu(11, 6, b"\x00\x01\x00\x05", length=50))
    send("c", b"", flags="FA")
    # port reuse: new SYN on the same 4-tuple with a different sequence number
    send("c", b"", flags="S", seqo=90000, adv=False)
    seq["c"] = 90001
    send("c", adu(12, 4, b"\x00\x08\x00\x01"))
    for _ in range(3):                                                       # non-Modbus traffic
        t[0] += 0.01
        p = Ether() / IP(src=S, dst="185.175.0.6") / TCP(sport=45000, dport=1099, flags="PA") / Raw(b"rmi")
        p.time = t[0]; pk.append(p)
    wrpcap(str(path), pk)


def test_known_answers(tmp_path):
    pcap = tmp_path / "syn.pcap"; build(pcap)
    summary = extract(str(pcap), str(tmp_path / "out"), quiet=True)
    m = pd.read_csv(tmp_path / "out_messages.csv")
    p = pd.read_csv(tmp_path / "out_packets.csv")
    assert len(m) == 13                                   # 12 + the request after port reuse
    assert sorted(set(m["trans_id"])) == list(range(1, 13))   # request + response share id 1
    assert (m["msg_in_segment"] > 0).sum() == 2           # stacked extras
    fc16 = m[m["func_code"] == 16].iloc[0]
    assert (fc16["address"], fc16["quantity"], fc16["byte_count"]) == (100, 2, 4)   # joined split message
    flags = m.set_index("trans_id")["flags"].fillna("")
    assert "mbap_len_exceeds_data" in flags[6]
    assert "mbap_len_invalid" in flags[8]
    assert "mbap_len_exceeds_data" in flags[11]
    assert flags[12] == ""                                
    assert m.set_index("trans_id").loc[9, "exception_code"] == 2
    assert "Retransmissions: 1" in summary
    assert "Sequence gaps: 0" in summary
    assert len(p) == len(p[p["dport"].eq(502) | p["sport"].eq(502)])  
    assert len(p) == 15    
