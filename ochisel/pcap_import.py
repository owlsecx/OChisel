from __future__ import annotations

import struct
from pathlib import Path
from typing import List

class PcapParseError(Exception):
    pass


def load_pcap(path: Path) -> List[bytes]:
    """
    Parse a libpcap file and return a list of raw packet bytes.
    Supports little-endian and big-endian magic numbers.
    """
    data = path.read_bytes()
    if len(data) < 24:
        raise PcapParseError("File too small to be a valid PCAP.")

    magic = struct.unpack_from("<I", data)[0]
    if magic == 0xA1B2C3D4:
        endian = "<"
    elif magic == 0xD4C3B2A1:
        endian = ">"
    else:
        raise PcapParseError(f"Invalid PCAP magic: 0x{magic:08x}")

    link_type = struct.unpack_from(f"{endian}I", data, 20)[0]
    offset    = 24
    packets: List[bytes] = []

    while offset + 16 <= len(data):
        incl_len = struct.unpack_from(f"{endian}I", data, offset + 8)[0]
        offset  += 16
        if offset + incl_len > len(data):
            break
        raw = data[offset:offset + incl_len]
        # Strip Ethernet header for LINKTYPE_EN10MB (1)
        if link_type == 1 and len(raw) >= 14:
            raw = raw[14:]
        packets.append(raw)
        offset += incl_len

    return packets
