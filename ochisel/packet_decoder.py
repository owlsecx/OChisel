from __future__ import annotations

import contextlib
import socket
import struct
from typing import Dict, Optional

from .hex_dump import _hex_dump
from .icmp_header_builder import _ICMP_TYPE_NAMES
from .input_helpers import _checksum
from .tcp_header_builder import _flags_str
from .terminal_colour_system import C, _err, _hit, color

def decode_packet(raw: bytes) -> Optional[Dict]:
    """
    Decode a raw IPv4 packet and return a structured dict.
    Prints a detailed breakdown to stdout.
    """
    if len(raw) < 20:
        _err("Packet too short — need at least 20 bytes for IPv4.")
        return None

    print()
    print(color("  ┌─ IPv4 HEADER", C.YELLOW + C.BOLD))

    (ihl_ver, tos, tot_len, ip_id, frag_off,
     ttl, proto, csum, src, dst) = struct.unpack("!BBHHHBBH4s4s", raw[:20])

    version   = ihl_ver >> 4
    ihl       = (ihl_ver & 0x0F) * 4
    src_ip    = socket.inet_ntoa(src)
    dst_ip    = socket.inet_ntoa(dst)
    df_bit    = bool(frag_off & 0x4000)
    mf_bit    = bool(frag_off & 0x2000)
    frag_ofs  = (frag_off & 0x1FFF) * 8
    proto_name = {6: "TCP", 17: "UDP", 1: "ICMP", 2: "IGMP",
                  41: "IPv6", 50: "ESP", 51: "AH"}.get(proto, f"#{proto}")

    # Validate IP checksum
    recv_csum = csum
    recalc    = _checksum(raw[:ihl])
    csum_ok   = color("✔ valid", C.GREEN) if recalc == 0 else color("✘ INVALID", C.RED)

    for k, v in [
        ("Version",       version),
        ("IHL",           f"{ihl} bytes"),
        ("TOS / DSCP",    f"0x{tos:02x}"),
        ("Total Length",  f"{tot_len} bytes"),
        ("Identification",f"0x{ip_id:04x}"),
        ("Flags",         f"DF={int(df_bit)} MF={int(mf_bit)}"),
        ("Fragment Off",  f"{frag_ofs} bytes"),
        ("TTL",           ttl),
        ("Protocol",      f"{proto_name}  ({proto})"),
        ("Checksum",      f"0x{recv_csum:04x}  [{csum_ok}]"),
        ("Src IP",        src_ip),
        ("Dst IP",        dst_ip),
    ]:
        _hit(f"  {k}", v)

    _hex_dump(raw[:ihl], col=C.ORANGE)

    rest = raw[ihl:]
    result: Dict = {
        "proto": proto, "src_ip": src_ip, "dst_ip": dst_ip,
        "ttl": ttl, "size": len(raw),
    }

    # ── TCP ──
    if proto == 6 and len(rest) >= 20:
        print()
        print(color("  ┌─ TCP HEADER", C.YELLOW + C.BOLD))
        sp, dp, seq, ack, off_res, flags, win, tcsum, urg = \
            struct.unpack("!HHLLBBHHH", rest[:20])
        data_off = (off_res >> 4) * 4

        for k, v in [
            ("Src Port",  sp),
            ("Dst Port",  dp),
            ("Sequence",  seq),
            ("Ack Num",   ack),
            ("Data Off",  f"{data_off} bytes"),
            ("Flags",     f"0x{flags:02x}  [{_flags_str(flags)}]"),
            ("Window",    win),
            ("Checksum",  f"0x{tcsum:04x}"),
            ("Urg Ptr",   urg),
        ]:
            _hit(f"  {k}", v)
        _hex_dump(rest[:data_off], col=C.CYAN)
        payload = rest[data_off:]
        if payload:
            print()
            print(color(f"  ┌─ PAYLOAD  ({len(payload)} bytes)", C.YELLOW + C.BOLD))
            _hex_dump(payload, col=C.DIM)
            with contextlib.suppress(UnicodeDecodeError):
                txt = payload.decode("utf-8", errors="replace")
                if any(0x20 <= ord(c) < 0x7F for c in txt):
                    print(color("  ┌─ ASCII PREVIEW", C.TEAL))
                    for line in txt.splitlines()[:8]:
                        print(color(f"    {line}", C.DIM))
        result.update({"src_port": sp, "dst_port": dp, "flags": flags})

    # ── UDP ──
    elif proto == 17 and len(rest) >= 8:
        print()
        print(color("  ┌─ UDP HEADER", C.YELLOW + C.BOLD))
        sp, dp, length, ucsum = struct.unpack("!HHHH", rest[:8])
        for k, v in [
            ("Src Port", sp), ("Dst Port", dp),
            ("Length",   f"{length} bytes"),
            ("Checksum", f"0x{ucsum:04x}"),
        ]:
            _hit(f"  {k}", v)
        _hex_dump(rest[:8], col=C.BLUE)
        if len(rest) > 8:
            pl = rest[8:]
            print()
            print(color(f"  ┌─ PAYLOAD  ({len(pl)} bytes)", C.YELLOW + C.BOLD))
            _hex_dump(pl, col=C.DIM)
        result.update({"src_port": sp, "dst_port": dp})

    # ── ICMP ──
    elif proto == 1 and len(rest) >= 4:
        print()
        print(color("  ┌─ ICMP", C.YELLOW + C.BOLD))
        icmp_type, code, icsum = struct.unpack("!BBH", rest[:4])
        type_name = _ICMP_TYPE_NAMES.get(icmp_type, f"Type {icmp_type}")
        for k, v in [
            ("Type",     f"{icmp_type}  ({type_name})"),
            ("Code",     code),
            ("Checksum", f"0x{icsum:04x}"),
        ]:
            _hit(f"  {k}", v)
        _hex_dump(rest, col=C.MAGENTA)
        result.update({"icmp_type": icmp_type, "icmp_code": code})

    print()
    return result
