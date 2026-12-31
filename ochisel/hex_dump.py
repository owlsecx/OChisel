from __future__ import annotations

from typing import Dict

from .packet_container import Packet
from .terminal_colour_system import C, SEP2, color

_SEC_COL: Dict[str, str] = {
    "IP Header":  C.ORANGE,
    "TCP Header": C.CYAN,
    "UDP Header": C.BLUE,
    "ICMP":       C.MAGENTA,
    "ARP":        C.PINK,
    "Payload":    C.DIM,
    "Fragment":   C.GREY,
}


def _hex_dump(
    data:   bytes,
    label:  str  = "",
    col:    str  = C.WHITE,
    indent: int  = 2,
    width:  int  = 16,
) -> None:
    pad = " " * indent
    if label:
        print(color(f"{pad}┌─ {label}  ({len(data)} bytes)",
                    C.YELLOW + C.BOLD))
    for i in range(0, len(data), width):
        chunk  = data[i:i + width]
        hex_p  = " ".join(f"{b:02x}" for b in chunk)
        asc_p  = "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in chunk)
        offset = color(f"0x{i:04x}", C.DIM)
        hex_s  = color(f"{hex_p:<{width * 3 - 1}}", col)
        asc_s  = color(f"│ {asc_p}", C.DIM)
        print(f"{pad}  {offset}  {hex_s}  {asc_s}")


def print_packet(pkt: Packet) -> None:
    print()
    print(SEP2)
    print(color(
        f"  ┌─ {pkt.protocol}  "
        f"{pkt.src_ip} → {pkt.dst_ip}  "
        f"({pkt.size} B)  {pkt.ts}",
        C.YELLOW + C.BOLD,
    ))
    print()
    for name, data in pkt.layers:
        if not data:
            continue
        col = _SEC_COL.get(name, C.WHITE)
        _hex_dump(data, name, col)
        print()
    print(SEP2)
