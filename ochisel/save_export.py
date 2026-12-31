from __future__ import annotations

from .htmlkit import html_page, html_table
import struct
import time
from datetime import datetime
from typing import List, Optional

from .packet_container import Packet
from .terminal_colour_system import C, DEV, REPORT_DIR, SITE, TOOL, VERSION, _ok, color

def _ensure_report_dir() -> None:
    REPORT_DIR.mkdir(parents=True, exist_ok=True)


def _pcap_global_header() -> bytes:
    """libpcap global header (magic, v2.4, snaplen 65535, LINKTYPE_RAW)."""
    return struct.pack(
        "<IHHiIII",
        0xA1B2C3D4,   # magic
        2, 4,         # version
        0,            # thiszone
        0,            # sigfigs
        65535,        # snaplen
        101,          # LINKTYPE_RAW  (IPv4/6 raw)
    )


def _pcap_record(data: bytes, ts: Optional[float] = None) -> bytes:
    t   = ts or time.time()
    sec = int(t)
    us  = int((t - sec) * 1_000_000)
    return struct.pack("<IIII", sec, us, len(data), len(data)) + data


def packet_page(pkt: Packet) -> str:
    """HTML report of one packet."""
    body = "<h2>Packet</h2>\n" + html_table(("Field", "Value"), [
        ("Protocol", pkt.protocol), ("Source", pkt.src_ip), ("Destination", pkt.dst_ip),
        ("Size", f"{pkt.size} bytes")] + [(str(k), v) for k, v in pkt.meta.items()])
    body += "<h2>Bytes</h2>\n" + html_table(("Layer", "Offset", "Hex", "Text"), [
        (name, f"0x{i:04x}", (data[i:i + 16].hex(" "), "b"),
         "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in data[i:i + 16]))
        for name, data in pkt.layers for i in range(0, len(data or b""), 16)])
    return html_page(TOOL, VERSION, f"{DEV} · {SITE}", "Packet Report", [("Time", pkt.ts)], body)


def save_packet(pkt: Packet, fmt: str = "all") -> None:
    """Save packet as bin / hex / txt / pcap / html (or all)."""
    _ensure_report_dir()
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")[:19]
    saved: List[str] = []

    if fmt in ("bin", "all"):
        p = REPORT_DIR / f"ochisel_{stamp}.bin"
        p.write_bytes(pkt.raw)
        saved.append(str(p))

    if fmt in ("pcap", "all"):
        p = REPORT_DIR / f"ochisel_{stamp}.pcap"
        p.write_bytes(_pcap_global_header() + _pcap_record(pkt.raw))
        saved.append(str(p))

    if fmt in ("hex", "all"):
        p   = REPORT_DIR / f"ochisel_{stamp}.hex"
        hx  = " ".join(f"{b:02x}" for b in pkt.raw)
        txt = (
            f"# {TOOL} {VERSION}  ·  {DEV}  ·  {SITE}\n"
            f"# Protocol : {pkt.protocol}\n"
            f"# Src      : {pkt.src_ip}\n"
            f"# Dst      : {pkt.dst_ip}\n"
            f"# Size     : {pkt.size} bytes\n"
            f"# Time     : {pkt.ts}\n\n"
            f"{hx}\n"
        )
        p.write_text(txt, encoding="utf-8")
        saved.append(str(p))

    if fmt in ("txt", "all"):
        p     = REPORT_DIR / f"ochisel_{stamp}.txt"
        lines = [
            f"{TOOL} {VERSION}  ·  {DEV}  ·  {SITE}",
            "=" * 68,
            f"Protocol : {pkt.protocol}",
            f"Src IP   : {pkt.src_ip}",
            f"Dst IP   : {pkt.dst_ip}",
            f"Size     : {pkt.size} bytes",
            f"Time     : {pkt.ts}",
            "=" * 68, "",
        ]
        for name, data in pkt.layers:
            if not data:
                continue
            lines.append(f"── {name}  ({len(data)} bytes) ──")
            for i in range(0, len(data), 16):
                chunk = data[i:i + 16]
                hx    = " ".join(f"{b:02x}" for b in chunk)
                asc   = "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in chunk)
                lines.append(f"  0x{i:04x}  {hx:<47}  | {asc}")
            lines.append("")
        lines += ["─" * 68, f"{TOOL}  ·  {DEV}  ·  {SITE}"]
        p.write_text("\n".join(lines), encoding="utf-8")
        saved.append(str(p))

    if fmt in ("html", "all"):
        p = REPORT_DIR / f"ochisel_{stamp}.html"
        p.write_text(packet_page(pkt), encoding="utf-8")
        saved.append(str(p))

    for fp in saved:
        _ok(f"Saved → {color(fp, C.TEAL)}")
