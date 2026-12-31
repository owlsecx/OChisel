from __future__ import annotations

import socket
import struct
import time
from datetime import datetime
from typing import List, Optional

from .privilege_check import _has_root
from .save_export import _ensure_report_dir, _pcap_global_header, _pcap_record
from .terminal_colour_system import C, REPORT_DIR, SEP3, _err, _info, _ok, _warn, color
from .transmit_engine import _stop_flood

def sniff(
    count:       int   = 20,
    proto_filter: Optional[str] = None,
    src_filter:   Optional[str] = None,
    dst_filter:   Optional[str] = None,
    port_filter:  Optional[int] = None,
    timeout:     float = 30.0,
    save_pcap:   bool  = False,
) -> List[bytes]:
    """
    Capture raw packets on the default interface.
    Returns list of captured raw bytes.
    """
    if not _has_root():
        _err("Sniffing requires root.")
        return []

    _info(f"Capturing up to {count} packets "
          f"(timeout {timeout}s) … Ctrl-C to stop.")
    print(SEP3)

    try:
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                          socket.htons(0x0800))
    except AttributeError:
        # macOS / Windows fallback
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_RAW,
                              socket.IPPROTO_IP)
            s.bind(("", 0))
            s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        except OSError as exc:
            _err(f"Cannot open raw socket: {exc}")
            return []

    s.settimeout(timeout)
    captured: List[bytes] = []
    _stop_flood.clear()
    start = time.time()

    proto_map = {"tcp": 6, "udp": 17, "icmp": 1}
    p_filter  = proto_map.get((proto_filter or "").lower())

    _fmt = (
        color("  {:<6}", C.DIM) +
        color(" {:<17}", C.CYAN) +
        color(" {:<17}", C.ORANGE) +
        color(" {:<8}", C.YELLOW) +
        color(" {:>6}B", C.GREEN)
    )
    print(color("  #      Src               Dst               Proto      Size",
                C.BOLD))
    print(SEP3)

    try:
        while len(captured) < count:
            if _stop_flood.is_set():
                break
            if time.time() - start > timeout:
                _warn("Capture timeout reached.")
                break
            try:
                raw, _ = s.recvfrom(65535)
            except socket.timeout:
                break

            # Strip Ethernet if using AF_PACKET
            if len(raw) > 14 and raw[12:14] in (b"\x08\x00", b"\x86\xDD"):
                raw = raw[14:]

            if len(raw) < 20:
                continue

            ihl   = (raw[0] & 0x0F) * 4
            proto = raw[9]
            sip   = socket.inet_ntoa(raw[12:16])
            dip   = socket.inet_ntoa(raw[16:20])

            if p_filter and proto != p_filter:
                continue
            if src_filter and sip != src_filter:
                continue
            if dst_filter and dip != dst_filter:
                continue

            pname  = {6: "TCP", 17: "UDP", 1: "ICMP"}.get(proto, f"#{proto}")
            sp, dp = 0, 0
            if proto in (6, 17) and len(raw) >= ihl + 4:
                sp, dp = struct.unpack_from("!HH", raw, ihl)
            if port_filter and port_filter not in (sp, dp):
                continue

            captured.append(raw)
            n = len(captured)
            port_s = f":{sp}→:{dp}" if sp else ""
            print(_fmt.format(n, sip, dip, pname + port_s, len(raw)))

    except KeyboardInterrupt:
        print()
        _warn("Capture interrupted.")
    finally:
        s.close()

    print(SEP3)
    _ok(f"Captured {len(captured)} packets.")

    if save_pcap and captured:
        _ensure_report_dir()
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        p     = REPORT_DIR / f"capture_{stamp}.pcap"
        with p.open("wb") as f:
            f.write(_pcap_global_header())
            for pkt in captured:
                f.write(_pcap_record(pkt))
        _ok(f"PCAP saved → {color(str(p), C.TEAL)}")

    return captured
