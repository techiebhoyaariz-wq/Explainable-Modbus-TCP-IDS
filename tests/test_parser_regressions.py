"""Modbus parser regression checks for byte counts and capture boundaries."""
import pandas as pd
from scapy.all import Ether, IP, TCP, Raw, wrpcap
from modbus_ids.extract import decode_pdu, extract


def test_fc16_quantity_must_match_byte_count():
    # FC16 quantity=2 requires 4 data bytes, not 2.
    decoded, flags = decode_pdu(16, bytes.fromhex("00010002020005"), True)
    assert decoded["quantity"] == 2
    assert "pdu_len_mismatch" in flags


def test_fc15_quantity_must_match_byte_count():
    # FC15 quantity=9 coils requires two bytes of packed values.
    decoded, flags = decode_pdu(15, bytes.fromhex("000100090100"), True)
    assert decoded["quantity"] == 9
    assert "pdu_len_mismatch" in flags


def test_truncated_capture_is_not_automatically_a_length_attack(tmp_path):
    import struct
    # A genuine request is cut at the end of this PCAP chunk.
    partial = struct.pack(">HHHB", 1, 0, 6, 1) + b"\x03\x00\x01"
    pkt = Ether()/IP(src="10.0.0.3", dst="10.0.0.4")/TCP(sport=40000,dport=502,flags="PA",seq=1)/Raw(partial)
    pkt.time = 1_700_000_000.0
    pcap = tmp_path/"partial.pcap"
    wrpcap(str(pcap), [pkt])
    extract(str(pcap), str(tmp_path/"partial"), quiet=True)
    m = pd.read_csv(tmp_path/"partial_messages.csv")
    assert len(m) == 1
    assert "incomplete_at_end_of_capture" in m.loc[0,"flags"]
    assert "mbap_len_exceeds_data" not in m.loc[0,"flags"]
    assert "pdu_len_mismatch" not in m.loc[0,"flags"]
    from modbus_ids.rules import detect_len
    assert detect_len(m, {}).empty
