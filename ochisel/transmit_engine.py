from __future__ import annotations

import random
import socket
import struct
import threading
import time
from typing import Dict

from .packet_container import Packet
from .terminal_colour_system import _err, _ok

_PROTO_NUM: Dict[str, int] = {
    "TCP":  socket.IPPROTO_TCP,
    "UDP":  socket.IPPROTO_UDP,
    "ICMP": socket.IPPROTO_ICMP,
}


_stop_flood = threading.Event()


def _make_raw_socket(proto_num: int) -> socket.socket:
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, proto_num)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    s.settimeout(5)
    return s


def transmit(
    pkt:   Packet,
    count: int   = 1,
    delay: float = 0.0,
    randomise_src_port: bool = False,
    randomise_ip_id:    bool = False,
    verbose: bool = True,
) -> int:
    """
    Send *count* copies of *pkt* via a raw socket.
    Returns number of packets actually sent.
    """
    proto_num = _PROTO_NUM.get(pkt.protocol, socket.IPPROTO_TCP)
    sent      = 0
    _stop_flood.clear()

    try:
        s = _make_raw_socket(proto_num)
    except PermissionError:
        _err("Permission denied — run as root/sudo.")
        return 0
    except OSError as exc:
        _err(f"Socket error: {exc}")
        return 0

    raw = bytearray(pkt.raw)

    try:
        for i in range(count):
            if _stop_flood.is_set():
                break
            # Optional randomisation
            if randomise_ip_id and len(raw) >= 6:
                struct.pack_into("!H", raw, 4, random.randint(1, 0xFFFF))
            s.sendto(bytes(raw), (pkt.dst_ip, 0))
            sent += 1
            if verbose and count <= 5:
                _ok(f"Sent packet {i+1}/{count}")
            if delay > 0 and i < count - 1:
                time.sleep(delay)
    except OSError as exc:
        _err(f"TX error after {sent} packets: {exc}")
    finally:
        s.close()

    return sent
