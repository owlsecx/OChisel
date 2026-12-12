from __future__ import annotations

import random
import socket
import time
from typing import List

from .ipv4_header_builder import build_ip_header
from .privilege_check import _has_root
from .tcp_header_builder import TCP_FLAGS, build_tcp_header
from .terminal_colour_system import _err, _ok, _warn
from .transmit_engine import _make_raw_socket, _stop_flood

def _fuzz_field(value: bytes, mode: str) -> bytes:
    """Mutate a single field's bytes according to *mode*."""
    if not value:
        return value
    if mode == "zero":
        return b"\x00" * len(value)
    if mode == "ff":
        return b"\xff" * len(value)
    if mode == "rand":
        return bytes(random.randint(0, 255) for _ in value)
    if mode == "flip":
        idx = random.randint(0, len(value) - 1)
        arr = bytearray(value)
        arr[idx] ^= 0xFF
        return bytes(arr)
    return value


def fuzz_tcp(
    src_ip:   str,
    dst_ip:   str,
    dst_port: int,
    count:    int   = 100,
    delay:    float = 0.05,
    modes:    List[str] = None,
) -> int:
    """
    Send *count* fuzzed TCP packets towards *dst_ip*:*dst_port*.
    Returns number sent.
    """
    if not _has_root():
        _err("Fuzzing requires root."); return 0
    if modes is None:
        modes = ["rand", "flip", "ff", "zero"]

    _warn(f"Fuzzing {dst_ip}:{dst_port} with {count} packets …")
    sent = 0

    try:
        s = _make_raw_socket(socket.IPPROTO_TCP)
    except OSError as exc:
        _err(str(exc)); return 0

    for i in range(count):
        if _stop_flood.is_set():
            break
        src_port = random.randint(1024, 65535)
        seq      = random.randint(0, 0xFFFFFFFF)
        flags    = random.choice(list(TCP_FLAGS.values()) +
                                 [0x00, 0xFF, 0x29])
        window   = random.randint(0, 65535)
        pay_len  = random.randint(0, 100)
        payload  = bytes(random.randint(0, 255) for _ in range(pay_len))

        tcp_hdr = build_tcp_header(
            src_ip, dst_ip, src_port, dst_port,
            flags, seq, 0, window, payload)
        ip_hdr  = build_ip_header(
            src_ip, dst_ip, 6,
            len(tcp_hdr) + len(payload),
            ttl=random.randint(1, 255))

        mode = random.choice(modes)
        if mode != "normal":
            raw = _fuzz_field(ip_hdr, mode) + tcp_hdr + payload
        else:
            raw = ip_hdr + tcp_hdr + payload

        try:
            s.sendto(raw, (dst_ip, 0))
            sent += 1
        except OSError:
            pass
        if delay > 0:
            time.sleep(delay)

    s.close()
    _ok(f"Fuzzing complete — {sent} packets sent.")
    return sent
