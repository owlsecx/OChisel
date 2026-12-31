from __future__ import annotations

import struct
import sys
import time
from pathlib import Path
from typing import Dict, Optional, Tuple

from .banner import show_banner
from .help import show_help
from .hex_dump import _hex_dump
from .input_helpers import _ask, _ask_bool, _checksum
from .packet_container import Packet
from .post_craft_actions import action_arp, action_decode, action_fuzzer, action_icmp, action_pcap_replay, action_quick_syn, action_scanner, action_sniffer, action_tcp, action_udp
from .save_export import save_packet
from .terminal_colour_system import C, DEV, SEP, SITE, _err, _hit, _info, _ok, _warn, clear, color, pause

def recompute_checksums(raw: bytes) -> Tuple[bytes, Dict[str, Tuple[int, int, bool]]]:
    """
    Recompute the IPv4 header checksum and any TCP/UDP/ICMP checksum.
    Returns (fixed_bytes, info) where info maps layer -> (old, new, was_valid).
    """
    if len(raw) < 20:
        raise ValueError("Need at least 20 bytes for an IPv4 header.")
    b   = bytearray(raw)
    ihl = (b[0] & 0x0F) * 4
    if ihl < 20 or len(b) < ihl:
        raise ValueError("Invalid IHL / truncated IPv4 header.")

    info: Dict[str, Tuple[int, int, bool]] = {}

    old_ip = (b[10] << 8) | b[11]
    b[10] = b[11] = 0
    ip_ck  = _checksum(bytes(b[:ihl]))
    struct.pack_into("!H", b, 10, ip_ck)
    info["IP"] = (old_ip, ip_ck, old_ip == ip_ck)

    proto = b[9]
    src   = bytes(b[12:16])
    dst   = bytes(b[16:20])
    l4len = len(b) - ihl

    if proto == 6 and l4len >= 20:
        old = (b[ihl + 16] << 8) | b[ihl + 17]
        b[ihl + 16] = b[ihl + 17] = 0
        pseudo = struct.pack("!4s4sBBH", src, dst, 0, 6, l4len)
        ck = _checksum(pseudo + bytes(b[ihl:]))
        struct.pack_into("!H", b, ihl + 16, ck)
        info["TCP"] = (old, ck, old == ck)
    elif proto == 17 and l4len >= 8:
        old = (b[ihl + 6] << 8) | b[ihl + 7]
        b[ihl + 6] = b[ihl + 7] = 0
        pseudo = struct.pack("!4s4sBBH", src, dst, 0, 17, l4len)
        ck = _checksum(pseudo + bytes(b[ihl:]))
        if ck == 0:
            ck = 0xFFFF          # RFC 768: 0 means "no checksum" → transmit 0xFFFF
        struct.pack_into("!H", b, ihl + 6, ck)
        info["UDP"] = (old, ck, old == ck)
    elif proto == 1 and l4len >= 4:
        old = (b[ihl + 2] << 8) | b[ihl + 3]
        b[ihl + 2] = b[ihl + 3] = 0
        ck = _checksum(bytes(b[ihl:]))
        struct.pack_into("!H", b, ihl + 2, ck)
        info["ICMP"] = (old, ck, old == ck)

    return bytes(b), info


def action_checksum_lab() -> None:
    show_banner("Checksum Lab")
    print(color("  ┌─ CHECKSUM LAB  —  verify & auto-fix", C.YELLOW + C.BOLD))
    print()
    print(f"  {color('[1]', C.GREEN)} Paste hex string")
    print(f"  {color('[2]', C.GREEN)} Load from .bin file")
    print()
    ch = _ask("Source", "1")

    raw: Optional[bytes] = None
    if ch == "2":
        fp = Path(_ask("File path", "packet.bin"))
        if not fp.exists():
            _err(f"File not found: {fp}"); pause(); return
        raw = fp.read_bytes()
    else:
        raw_hex = input(color("  [»] Hex: ", C.CYAN)).strip().replace(" ", "")
        try:
            raw = bytes.fromhex(raw_hex)
        except ValueError:
            _err("Invalid hex string."); pause(); return

    try:
        fixed, info = recompute_checksums(raw)
    except ValueError as exc:
        _err(str(exc)); pause(); return

    print()
    print(color("  ┌─ CHECKSUM REPORT", C.YELLOW + C.BOLD))
    for layer, (old, new, okv) in info.items():
        state = color("✔ valid", C.GREEN) if okv else color("✘ fixed", C.RED)
        _hit(f"  {layer}", f"0x{old:04x} → 0x{new:04x}  [{state}]",
             C.GREEN if okv else C.ORANGE)

    if fixed != raw:
        _warn("One or more checksums were incorrect — corrected copy built.")
        _hex_dump(fixed, "Corrected packet", C.TEAL)
        if _ask_bool("Save corrected packet?", True):
            pkt = Packet("FIXED", "-", "-", fixed, [("Corrected", fixed)])
            save_packet(pkt, "bin")
    else:
        _ok("All checksums already valid — nothing to fix.")
    pause()


def _load_bytes_source(label: str) -> Optional[bytes]:
    print(f"  {color('[1]', C.GREEN)} Paste hex   "
          f"  {color('[2]', C.GREEN)} Load .bin file")
    ch = _ask(f"{label} source", "1")
    if ch == "2":
        fp = Path(_ask(f"{label} file path", "packet.bin"))
        if not fp.exists():
            _err(f"File not found: {fp}"); return None
        return fp.read_bytes()
    raw_hex = input(color(f"  [»] {label} hex: ", C.CYAN)).strip().replace(" ", "")
    try:
        return bytes.fromhex(raw_hex)
    except ValueError:
        _err("Invalid hex string."); return None


def action_diff() -> None:
    show_banner("Packet Diff")
    print(color("  ┌─ PACKET DIFF  —  byte-level comparison", C.YELLOW + C.BOLD))
    print()
    a = _load_bytes_source("Packet A")
    if a is None:
        pause(); return
    print()
    b = _load_bytes_source("Packet B")
    if b is None:
        pause(); return

    print()
    print(color("  ┌─ DIFF SUMMARY", C.YELLOW + C.BOLD))
    _hit("  Length A", f"{len(a)} bytes")
    _hit("  Length B", f"{len(b)} bytes")
    n    = min(len(a), len(b))
    diffs = [(i, a[i], b[i]) for i in range(n) if a[i] != b[i]]
    _hit("  Overlap",    f"{n} bytes")
    _hit("  Byte diffs", f"{len(diffs)}",
         C.GREEN if not diffs and len(a) == len(b) else C.ORANGE)

    if diffs:
        print()
        print(color("  ┌─ BYTE DIFFERENCES  (offset: A → B)", C.YELLOW + C.BOLD))
        for off, av, bv in diffs[:256]:
            print(f"    {color(f'0x{off:04x}', C.DIM)}  "
                  f"{color(f'{av:02x}', C.CYAN)} → {color(f'{bv:02x}', C.ORANGE)}")
        if len(diffs) > 256:
            _info(f"... {len(diffs) - 256} more differing bytes omitted.")
    if len(a) != len(b):
        longer = "A" if len(a) > len(b) else "B"
        _warn(f"Packet {longer} has {abs(len(a) - len(b))} extra trailing byte(s).")
    if not diffs and len(a) == len(b):
        _ok("Packets are byte-for-byte identical.")
    pause()


_MENU_ITEMS = [
    ("1", "Craft TCP",       "full TCP/IP builder + flag presets"),
    ("2", "Craft UDP",       "UDP datagram with payload"),
    ("3", "Craft ICMP",      "12 ICMP type presets"),
    ("4", "Craft ARP",       "ARP request / reply"),
    ("5", "Decode Hex/File", "hex / .bin / .pcap → field breakdown"),
    ("6", "Quick SYN",       "fast SYN craft + optional transmit"),
    ("7", "Live Sniffer",    "capture + filter + PCAP export"),
    ("8", "Port Scanner",    "SYN / connect scan, multi-threaded"),
    ("9", "PCAP Replay",     "retransmit packets from .pcap"),
    ("A", "Fuzzer",          "randomised TCP protocol mutation"),
    ("B", "Checksum Lab",    "verify & auto-fix IP/TCP/UDP/ICMP checksums"),
    ("C", "Packet Diff",     "byte-level diff of two packets"),
]


_ACTION_MAP = {
    "1": action_tcp,
    "2": action_udp,
    "3": action_icmp,
    "4": action_arp,
    "5": action_decode,
    "6": action_quick_syn,
    "7": action_sniffer,
    "8": action_scanner,
    "9": action_pcap_replay,
    "A": action_fuzzer,
    "B": action_checksum_lab,
    "C": action_diff,
    "H": show_help,
}


def main_menu() -> None:
    while True:
        show_banner()

        for key, name, desc in _MENU_ITEMS:
            k_c = color(f"[{key}]", C.CYAN)
            n_c = color(f"{name:<20}", C.WHITE)
            d_c = color(f"─ {desc}", C.DIM)
            print(f"  {k_c}  {n_c} {d_c}")

        print()
        print(
            f"  {color('[H]', C.YELLOW)}  {color('Help', C.YELLOW)}"
            f"                                "
            f"{color('[X]', C.RED)}  {color('Exit', C.RED)}"
        )
        print()
        print(SEP)

        choice = input(color("  [»] Select: ", C.CYAN)).strip().upper()

        if choice in _ACTION_MAP:
            _ACTION_MAP[choice]()
        elif choice in ("X", "Q", "0", "EXIT", "QUIT"):
            clear()
            print(color(
                f"\n  [✔] OChisel closed.  {DEV}  ·  {SITE}\n",
                C.CYAN,
            ))
            sys.exit(0)
        else:
            _warn("Invalid choice.")
            time.sleep(0.4)
