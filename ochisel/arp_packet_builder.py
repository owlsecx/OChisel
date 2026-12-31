from __future__ import annotations

import socket
import struct

def build_arp_packet(
    src_mac:  str,
    src_ip:   str,
    dst_mac:  str,
    dst_ip:   str,
    op:       int = 1,           # 1=request 2=reply
) -> bytes:
    """Build a raw ARP packet (28 bytes, no Ethernet framing)."""
    def _mac_bytes(m: str) -> bytes:
        return bytes(int(x, 16) for x in m.replace("-", ":").split(":"))

    hw_type  = 1        # Ethernet
    proto    = 0x0800   # IPv4
    hw_size  = 6
    p_size   = 4
    smac     = _mac_bytes(src_mac)
    dmac     = _mac_bytes(dst_mac)
    sip      = socket.inet_aton(src_ip)
    dip      = socket.inet_aton(dst_ip)
    return struct.pack("!HHBBH", hw_type, proto, hw_size, p_size, op) \
         + smac + sip + dmac + dip
