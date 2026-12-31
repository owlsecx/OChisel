from __future__ import annotations

import socket
import struct

from .input_helpers import _checksum

def build_udp_header(
    src_ip:   str,
    dst_ip:   str,
    src_port: int,
    dst_port: int,
    payload:  bytes,
) -> bytes:
    """Build a UDP header (8 bytes) with checksum."""
    length  = 8 + len(payload)
    udp_s   = struct.pack("!HHHH", src_port, dst_port, length, 0)
    pseudo  = struct.pack(
        "!4s4sBBH",
        socket.inet_aton(src_ip), socket.inet_aton(dst_ip),
        0, 17, length,
    )
    csum = _checksum(pseudo + udp_s + payload)
    return struct.pack("!HHHH", src_port, dst_port, length, csum)
