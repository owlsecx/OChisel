from __future__ import annotations

import socket
import struct
from typing import Dict, Optional, Tuple

from .input_helpers import _checksum

TCP_FLAGS = {
    "FIN": 0x01, "SYN": 0x02, "RST": 0x04,
    "PSH": 0x08, "ACK": 0x10, "URG": 0x20,
    "ECE": 0x40, "CWR": 0x80,
}


FLAG_PRESETS: Dict[str, Tuple[str, Optional[int], str]] = {
    "1":  ("SYN",     0x02, "TCP three-way handshake initiation"),
    "2":  ("SYN-ACK", 0x12, "Server handshake reply"),
    "3":  ("ACK",     0x10, "Acknowledgement"),
    "4":  ("FIN-ACK", 0x11, "Graceful connection teardown"),
    "5":  ("RST",     0x04, "Reset / forceful close"),
    "6":  ("RST-ACK", 0x14, "Reset + acknowledgement"),
    "7":  ("PSH-ACK", 0x18, "Data push with acknowledgement"),
    "8":  ("FIN",     0x01, "FIN-only (half-close)"),
    "9":  ("URG-PSH-ACK", 0x38, "Urgent + Push + ACK"),
    "A":  ("XMAS",    0x29, "FIN+PSH+URG — stealth scan"),
    "B":  ("NULL",    0x00, "No flags — null scan"),
    "C":  ("BOGUS",   0xFF, "All flags set — fuzzing"),
    "0":  ("Custom",  None, "Enter your own hex bitmask"),
}


def _flags_str(flags: int) -> str:
    active = [name for name, val in TCP_FLAGS.items() if flags & val]
    return "+".join(active) if active else "NONE"


def build_tcp_header(
    src_ip:   str,
    dst_ip:   str,
    src_port: int,
    dst_port: int,
    flags:    int,
    seq:      int,
    ack:      int,
    window:   int,
    payload:  bytes,
    options:  bytes = b"",
) -> bytes:
    """Build a TCP segment (20 + options bytes) with correct checksum."""
    # Pad options to 4-byte boundary
    if len(options) % 4:
        options += b"\x00" * (4 - len(options) % 4)
    data_off   = (5 + len(options) // 4) << 4
    tcp_stub   = struct.pack(
        "!HHLLBBHHH",
        src_port, dst_port,
        seq & 0xFFFFFFFF, ack & 0xFFFFFFFF,
        data_off, flags, window, 0, 0,
    ) + options

    tcp_len    = len(tcp_stub) + len(payload)
    pseudo     = struct.pack(
        "!4s4sBBH",
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
        0, 6, tcp_len,
    )
    csum = _checksum(pseudo + tcp_stub + payload)

    return struct.pack(
        "!HHLLBBHHH",
        src_port, dst_port,
        seq & 0xFFFFFFFF, ack & 0xFFFFFFFF,
        data_off, flags, window, csum, 0,
    ) + options
