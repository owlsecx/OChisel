from __future__ import annotations

import struct
from typing import Dict, Tuple

from .input_helpers import _checksum

ICMP_TYPES: Dict[str, Tuple[int, int, str]] = {
    "1": (8,  0, "Echo Request"),
    "2": (0,  0, "Echo Reply"),
    "3": (3,  0, "Destination Unreachable — Net"),
    "4": (3,  1, "Destination Unreachable — Host"),
    "5": (3,  3, "Destination Unreachable — Port"),
    "6": (11, 0, "Time Exceeded — TTL in transit"),
    "7": (11, 1, "Time Exceeded — Fragment reassembly"),
    "8": (5,  0, "Redirect for Network"),
    "9": (13, 0, "Timestamp Request"),
    "A": (14, 0, "Timestamp Reply"),
    "B": (17, 0, "Address Mask Request"),
    "C": (15, 0, "Information Request"),
}


_ICMP_TYPE_NAMES: Dict[int, str] = {
    0:  "Echo Reply",
    3:  "Destination Unreachable",
    5:  "Redirect",
    8:  "Echo Request",
    11: "Time Exceeded",
    12: "Parameter Problem",
    13: "Timestamp",
    14: "Timestamp Reply",
    15: "Information Request",
    17: "Address Mask Request",
}


def build_icmp_packet(
    icmp_type: int = 8,
    code:      int = 0,
    icmp_id:   int = 1,
    seq:       int = 1,
    payload:   bytes = b"",
) -> bytes:
    """Build an ICMP packet with correct checksum."""
    body = (struct.pack("!HH", icmp_id, seq)
            if icmp_type in (0, 8, 13, 14, 17, 18)
            else struct.pack("!I", 0))
    stub = struct.pack("!BBH", icmp_type, code, 0) + body + payload
    csum = _checksum(stub)
    return struct.pack("!BBH", icmp_type, code, csum) + body + payload
