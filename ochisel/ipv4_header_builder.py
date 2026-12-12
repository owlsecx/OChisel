from __future__ import annotations

import random
import socket
import struct

from .input_helpers import _checksum

def build_ip_header(
    src_ip:      str,
    dst_ip:      str,
    protocol:    int,
    payload_len: int,
    ttl:         int   = 64,
    ip_id:       int   = 0,
    tos:         int   = 0,
    frag_off:    int   = 0,
    dont_frag:   bool  = False,
) -> bytes:
    """Build a standard IPv4 header with correct checksum."""
    if ip_id == 0:
        ip_id = random.randint(1, 0xFFFF)
    if dont_frag:
        frag_off |= 0x4000

    ihl_ver = (4 << 4) | 5
    tot_len = 20 + payload_len
    p_src   = socket.inet_aton(src_ip)
    p_dst   = socket.inet_aton(dst_ip)

    hdr = struct.pack(
        "!BBHHHBBH4s4s",
        ihl_ver, tos, tot_len, ip_id, frag_off,
        ttl, protocol, 0, p_src, p_dst,
    )
    csum = _checksum(hdr)
    return struct.pack(
        "!BBHHHBBH4s4s",
        ihl_ver, tos, tot_len, ip_id, frag_off,
        ttl, protocol, csum, p_src, p_dst,
    )
