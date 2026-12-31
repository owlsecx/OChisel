from __future__ import annotations

import itertools
import random
import signal
import socket
import struct
import time
from pathlib import Path
from typing import List, Optional

from .arp_packet_builder import build_arp_packet
from .banner import show_banner
from .hex_dump import print_packet
from .icmp_header_builder import ICMP_TYPES, build_icmp_packet
from .input_helpers import _ask, _ask_bool, _ask_int, _resolve
from .ipv4_header_builder import build_ip_header
from .packet_container import Packet
from .packet_decoder import decode_packet
from .payload_helper_shared_by_tcp_udp_actions import _ask_payload
from .pcap_import import PcapParseError, load_pcap
from .port_scanner import _COMMON_PORTS, port_scan
from .privilege_check import _has_root
from .protocol_fuzzer import fuzz_tcp
from .save_export import save_packet
from .sniffer import sniff
from .tcp_header_builder import FLAG_PRESETS, _flags_str, build_tcp_header
from .terminal_colour_system import C, SEP, _err, _hit, _info, _ok, _warn, color, pause
from .transmit_engine import _make_raw_socket, _stop_flood, transmit
from .udp_header_builder import build_udp_header

def _post_craft(pkt: Packet) -> None:
    print()
    print(SEP)
    print(
        f"  {color('[T]', C.RED)}  Transmit"
        f"  {color('[F]', C.ORANGE)}  Flood"
        f"  {color('[S]', C.GREEN)}  Save"
        f"  {color('[R]', C.CYAN)}  Replay-loop"
        f"  {color('[↩]', C.DIM)}  Skip"
    )
    print()
    ch = input(color("  [»] Action: ", C.CYAN)).strip().upper()

    if ch == "T":
        if not _has_root():
            _warn("Transmit requires root/sudo.")
        else:
            n     = _ask_int("Packets to send", 1, 1, 9999)
            d     = float(_ask("Delay between packets (s)", "0"))
            rip   = _ask_bool("Randomise IP-ID?", False)
            sent  = transmit(pkt, n, d, randomise_ip_id=rip)
            _ok(f"{sent} packet(s) sent.")

    elif ch == "F":
        if not _has_root():
            _warn("Flood requires root/sudo.")
        else:
            n = _ask_int("Packet count", 1000, 1, 9_999_999)
            d = float(_ask("Delay (s, 0=max speed)", "0"))

            def _sigint(*_: object) -> None:
                _stop_flood.set()

            old = signal.signal(signal.SIGINT, _sigint)
            _warn(f"Flooding {pkt.dst_ip}  [{pkt.protocol}]  "
                  f"{n} pkts — Ctrl-C to abort")
            t0   = time.time()
            sent = transmit(pkt, n, d, verbose=False,
                            randomise_ip_id=True)
            ela  = time.time() - t0
            signal.signal(signal.SIGINT, old)
            rate = f"{sent/ela:.0f} pps" if ela > 0 else "—"
            _ok(f"{sent} packets  {ela:.2f}s  [{rate}]")

    elif ch == "R":
        if not _has_root():
            _warn("Replay requires root/sudo.")
        else:
            loops = _ask_int("Loop iterations (0=∞)", 10, 0, 99999)
            d     = float(_ask("Delay between loops (s)", "1"))
            _info("Press Ctrl-C to stop replay.")
            it    = range(loops) if loops > 0 else itertools.count()
            try:
                for i in it:
                    transmit(pkt, 1, verbose=False)
                    _ok(f"Replay #{i+1}")
                    time.sleep(d)
            except KeyboardInterrupt:
                _warn("Replay stopped.")

    elif ch == "S":
        print()
        for k, lbl in [("1","Binary .bin"), ("2","Hex text .hex"),
                        ("3","TXT report .txt"), ("4","PCAP .pcap"),
                        ("5","All formats"), ("6","HTML report .html")]:
            print(f"  {color(f'[{k}]', C.GREEN)}  {lbl}")
        fc  = _ask("Format", "5")
        fmt = {"1":"bin","2":"hex","3":"txt",
               "4":"pcap","5":"all","6":"html"}.get(fc, "all")
        save_packet(pkt, fmt)

    print(SEP)


def action_tcp() -> None:
    show_banner("Craft TCP Packet")
    print(color("  ┌─ CRAFT TCP PACKET", C.YELLOW + C.BOLD))
    print()

    try:
        src_ip = _resolve(_ask("Source IP / hostname",   "192.168.1.100"))
        dst_ip = _resolve(_ask("Destination IP / host",  "10.0.0.1"))
    except ValueError as exc:
        _err(str(exc)); pause(); return

    src_port = _ask_int("Source Port",      random.randint(49152, 65535), 1, 65535)
    dst_port = _ask_int("Destination Port", 80,     1, 65535)
    seq      = _ask_int("Sequence Number",  random.randint(0, 0xFFFFFFFF), 0, 0xFFFFFFFF)
    ack      = _ask_int("Acknowledgment",   0,      0, 0xFFFFFFFF)
    window   = _ask_int("Window Size",      65535,  1, 65535)
    ttl      = _ask_int("TTL",              64,     1, 255)
    ip_id    = _ask_int("IP ID (0=random)", 0,      0, 0xFFFF)
    tos      = _ask_int("TOS / DSCP (hex)", 0,      0, 0xFF)

    # TCP options (MSS)
    use_mss  = _ask_bool("Add MSS TCP option?", False)
    tcp_opts = b""
    if use_mss:
        mss     = _ask_int("MSS value", 1460, 1, 65495)
        tcp_opts = struct.pack("!BBH", 2, 4, mss)  # MSS option

    # Flags
    print()
    print(color("  ┌─ TCP FLAGS", C.YELLOW + C.BOLD))
    for k, (name, val, desc) in FLAG_PRESETS.items():
        val_s = (color(f"0x{val:02x}", C.DIM) if val is not None
                 else color("custom", C.DIM))
        print(f"  {color(f'[{k}]', C.GREEN)}"
              f"  {color(name, C.WHITE):<14}"
              f"  {val_s:<14}"
              f"  {color(desc, C.DIM)}")
    print()
    fc = _ask("Flag preset", "1")
    if fc in FLAG_PRESETS:
        _, fval, _ = FLAG_PRESETS[fc]
        if fval is None:
            raw_f = _ask("Flags hex (e.g. 0x12)", "0x02")
            try:
                flags = int(raw_f, 16)
            except ValueError:
                flags = 0x02
        else:
            flags = fval
    else:
        flags = 0x02

    # Payload
    payload = _ask_payload()

    # Build
    print()
    _info("Building packet …")
    tcp_hdr = build_tcp_header(
        src_ip, dst_ip, src_port, dst_port,
        flags, seq, ack, window, payload, tcp_opts)
    ip_hdr  = build_ip_header(
        src_ip, dst_ip, 6,
        len(tcp_hdr) + len(payload),
        ttl=ttl, ip_id=ip_id, tos=tos)
    raw     = ip_hdr + tcp_hdr + payload

    pkt = Packet("TCP", src_ip, dst_ip, raw, [
        ("IP Header",  ip_hdr),
        ("TCP Header", tcp_hdr),
        ("Payload",    payload),
    ])
    print_packet(pkt)
    print(color("  ┌─ PACKET SUMMARY", C.YELLOW + C.BOLD))
    _hit("Src",        f"{src_ip}:{src_port}")
    _hit("Dst",        f"{dst_ip}:{dst_port}")
    _hit("Flags",      f"0x{flags:02x}  [{_flags_str(flags)}]", C.CYAN)
    _hit("Seq / Ack",  f"{seq} / {ack}")
    _hit("TTL",        ttl)
    _hit("Total Size", f"{pkt.size} bytes", C.GREEN)

    _post_craft(pkt)
    pause()


def action_udp() -> None:
    show_banner("Craft UDP Packet")
    print(color("  ┌─ CRAFT UDP PACKET", C.YELLOW + C.BOLD))
    print()

    try:
        src_ip = _resolve(_ask("Source IP",      "192.168.1.100"))
        dst_ip = _resolve(_ask("Destination IP", "10.0.0.1"))
    except ValueError as exc:
        _err(str(exc)); pause(); return

    src_port = _ask_int("Source Port",      random.randint(49152, 65535), 1, 65535)
    dst_port = _ask_int("Destination Port", 53, 1, 65535)
    ttl      = _ask_int("TTL",              64, 1, 255)
    ip_id    = _ask_int("IP ID (0=random)", 0,  0, 0xFFFF)
    payload  = _ask_payload()

    udp_hdr = build_udp_header(src_ip, dst_ip, src_port, dst_port, payload)
    ip_hdr  = build_ip_header(src_ip, dst_ip, 17,
                               len(udp_hdr) + len(payload),
                               ttl=ttl, ip_id=ip_id)
    raw     = ip_hdr + udp_hdr + payload

    pkt = Packet("UDP", src_ip, dst_ip, raw, [
        ("IP Header",  ip_hdr),
        ("UDP Header", udp_hdr),
        ("Payload",    payload),
    ])
    print_packet(pkt)
    _hit("Src",        f"{src_ip}:{src_port}")
    _hit("Dst",        f"{dst_ip}:{dst_port}")
    _hit("Total Size", f"{pkt.size} bytes", C.GREEN)

    _post_craft(pkt)
    pause()


def action_icmp() -> None:
    show_banner("Craft ICMP Packet")
    print(color("  ┌─ CRAFT ICMP PACKET", C.YELLOW + C.BOLD))
    print()

    try:
        src_ip = _resolve(_ask("Source IP",      "192.168.1.100"))
        dst_ip = _resolve(_ask("Destination IP", "10.0.0.1"))
    except ValueError as exc:
        _err(str(exc)); pause(); return

    ttl   = _ask_int("TTL",              64,     1, 255)
    ip_id = _ask_int("IP ID (0=random)", 0,      0, 0xFFFF)

    print()
    print(color("  ┌─ ICMP TYPE", C.YELLOW + C.BOLD))
    for k, (t, c, desc) in ICMP_TYPES.items():
        print(f"  {color(f'[{k}]', C.GREEN)}"
              f"  {color(f'T{t}/C{c}', C.CYAN):<12}"
              f"  {color(desc, C.DIM)}")
    print()
    tc = _ask("ICMP preset", "1").upper()
    if tc in ICMP_TYPES:
        icmp_type, code, _ = ICMP_TYPES[tc]
    else:
        icmp_type = _ask_int("Type (0-255)", 8, 0, 255)
        code      = _ask_int("Code (0-255)", 0, 0, 255)

    icmp_id = _ask_int("ICMP ID",       0x0001, 0, 0xFFFF)
    seq     = _ask_int("Sequence",      1,      0, 0xFFFF)
    n       = _ask_int("Payload bytes", 56,     0, 1400)
    payload = (b"abcdefghijklmnopqrstuvwxyz"
               b"0123456789ABCDEFGHIJKLMNOP" * 60)[:n]

    icmp_pkt = build_icmp_packet(icmp_type, code, icmp_id, seq, payload)
    ip_hdr   = build_ip_header(src_ip, dst_ip, 1,
                                len(icmp_pkt), ttl=ttl, ip_id=ip_id)
    raw      = ip_hdr + icmp_pkt

    pkt = Packet("ICMP", src_ip, dst_ip, raw, [
        ("IP Header", ip_hdr),
        ("ICMP",      icmp_pkt),
    ])
    print_packet(pkt)
    type_desc = ICMP_TYPES.get(tc, (icmp_type, code, f"Type {icmp_type}"))[2]
    _hit("Type",       f"{icmp_type}  ({type_desc})")
    _hit("Src",        src_ip)
    _hit("Dst",        dst_ip)
    _hit("Total Size", f"{pkt.size} bytes", C.GREEN)

    _post_craft(pkt)
    pause()


def action_arp() -> None:
    show_banner("Craft ARP Packet")
    print(color("  ┌─ CRAFT ARP PACKET", C.YELLOW + C.BOLD))
    print()
    _info("ARP packets are Ethernet-layer.  "
          "The raw bytes represent the 28-byte ARP payload.")
    print()

    src_mac = _ask("Sender MAC  (xx:xx:xx:xx:xx:xx)", "de:ad:be:ef:ca:fe")
    src_ip  = _ask("Sender IP",    "192.168.1.100")
    dst_mac = _ask("Target MAC  (ff:ff:ff:ff:ff:ff = broadcast)",
                    "ff:ff:ff:ff:ff:ff")
    dst_ip  = _ask("Target IP",    "192.168.1.1")
    print()
    print(f"  {color('[1]', C.GREEN)} ARP Request  "
          f"  {color('[2]', C.GREEN)} ARP Reply")
    op = _ask_int("Operation", 1, 1, 2)

    try:
        arp_raw = build_arp_packet(src_mac, src_ip, dst_mac, dst_ip, op)
    except Exception as exc:
        _err(f"ARP build error: {exc}"); pause(); return

    pkt = Packet("ARP", src_ip, dst_ip, arp_raw, [("ARP", arp_raw)])
    print_packet(pkt)
    _hit("Operation",  "Request" if op == 1 else "Reply")
    _hit("Sender",     f"{src_mac}  /  {src_ip}")
    _hit("Target",     f"{dst_mac}  /  {dst_ip}")
    _hit("Total Size", f"{pkt.size} bytes", C.GREEN)
    _warn("Save/inspect only — L2 TX not supported in this mode.")
    if _ask_bool("Save to file?", True):
        save_packet(pkt, "all")
    pause()


def action_quick_syn() -> None:
    show_banner("Quick SYN")
    print(color("  ┌─ QUICK SYN PACKET", C.YELLOW + C.BOLD))
    print()

    try:
        src_ip   = _resolve(_ask("Source IP",        "192.168.1.100"))
        dst_ip   = _resolve(_ask("Destination IP",   "10.0.0.1"))
    except ValueError as exc:
        _err(str(exc)); pause(); return

    dst_port = _ask_int("Destination Port", 80,                  1, 65535)
    src_port = _ask_int("Source Port",      random.randint(40000, 60000), 1, 65535)

    tcp_hdr = build_tcp_header(
        src_ip, dst_ip, src_port, dst_port,
        0x02, random.randint(0, 0xFFFFFFFF), 0, 65535, b"")
    ip_hdr  = build_ip_header(src_ip, dst_ip, 6, len(tcp_hdr))
    raw     = ip_hdr + tcp_hdr

    pkt = Packet("TCP", src_ip, dst_ip, raw, [
        ("IP Header",  ip_hdr),
        ("TCP Header", tcp_hdr),
    ])
    print_packet(pkt)
    _hit("SYN",      f"{src_ip}:{src_port} → {dst_ip}:{dst_port}")
    _hit("Size",     f"{pkt.size} bytes", C.GREEN)

    _post_craft(pkt)
    pause()


def action_decode() -> None:
    show_banner("Decode Packet")
    print(color("  ┌─ DECODE RAW PACKET", C.YELLOW + C.BOLD))
    print()
    print(f"  {color('[1]', C.GREEN)} Paste hex string")
    print(f"  {color('[2]', C.GREEN)} Load from .bin file")
    print(f"  {color('[3]', C.GREEN)} Load from .pcap file (first packet)")
    print()
    ch = _ask("Source", "1")

    raw: Optional[bytes] = None

    if ch == "1":
        _info("Paste hex bytes (space-separated or continuous).")
        _info("Example: 45 00 00 3c 1a 2b …")
        print()
        raw_hex = input(color("  [»] Hex: ", C.CYAN)).strip().replace(" ", "")
        try:
            raw = bytes.fromhex(raw_hex)
        except ValueError:
            _err("Invalid hex string."); pause(); return

    elif ch == "2":
        fp = Path(_ask("File path", "packet.bin"))
        if not fp.exists():
            _err(f"File not found: {fp}"); pause(); return
        raw = fp.read_bytes()

    elif ch == "3":
        fp = Path(_ask("PCAP file path", "capture.pcap"))
        if not fp.exists():
            _err(f"File not found: {fp}"); pause(); return
        try:
            pkts = load_pcap(fp)
            if not pkts:
                _err("No packets found in PCAP."); pause(); return
            raw = pkts[0]
            _ok(f"Loaded {len(pkts)} packets; decoding first.")
        except PcapParseError as exc:
            _err(str(exc)); pause(); return

    if raw is None:
        pause(); return

    _info(f"Decoding {len(raw)} bytes …")
    decode_packet(raw)
    pause()


def action_sniffer() -> None:
    show_banner("Packet Sniffer")
    print(color("  ┌─ LIVE PACKET CAPTURE", C.YELLOW + C.BOLD))
    print()

    if not _has_root():
        _err("Sniffing requires root."); pause(); return

    count   = _ask_int("Max packets",           50,  1, 9999)
    timeout = float(_ask("Timeout (s)",          "30"))
    pf      = _ask("Protocol filter (tcp/udp/icmp/any)", "any")
    sf      = _ask("Src IP filter (blank=any)",           "")
    df      = _ask("Dst IP filter (blank=any)",           "")
    pport   = _ask_int("Port filter (0=any)",              0, 0, 65535)
    sv      = _ask_bool("Save to PCAP?",                   True)

    sniff(
        count=count,
        proto_filter=pf if pf != "any" else None,
        src_filter=sf  or None,
        dst_filter=df  or None,
        port_filter=pport or None,
        timeout=timeout,
        save_pcap=sv,
    )
    pause()


def _parse_port_spec(spec: str) -> List[int]:
    """
    Parse port specification: single, range, comma-separated,
    or keywords 'common' / 'all'.
    """
    spec = spec.strip().lower()
    if spec == "common":
        return sorted(_COMMON_PORTS.keys())
    if spec == "all":
        return list(range(1, 65536))
    ports: List[int] = []
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            lo, hi = part.split("-", 1)
            ports.extend(range(int(lo), int(hi) + 1))
        else:
            ports.append(int(part))
    return sorted(set(ports))


def action_scanner() -> None:
    show_banner("Port Scanner")
    print(color("  ┌─ TCP PORT SCANNER", C.YELLOW + C.BOLD))
    print()
    _info("Port spec examples:  80  |  22,80,443  |  1-1024  |  common  |  all")
    print()

    try:
        src_ip = _resolve(_ask("Source IP",       "192.168.1.100"))
        dst_ip = _resolve(_ask("Target IP / host", "10.0.0.1"))
    except ValueError as exc:
        _err(str(exc)); pause(); return

    spec    = _ask("Ports", "common")
    try:
        ports = _parse_port_spec(spec)
    except ValueError:
        _err("Invalid port specification."); pause(); return

    threads = _ask_int("Thread count",  50,  1, 500)
    timeout = float(_ask("Probe timeout (s)", "1.5"))
    syn_ok  = _has_root()
    if syn_ok:
        syn_ok = _ask_bool("Use SYN scan (requires root)?", True)
    else:
        _info("No root — falling back to TCP connect scan.")

    results = port_scan(src_ip, dst_ip, ports, threads, timeout, syn_ok)

    if results:
        print()
        print(color("  ┌─ OPEN PORTS SUMMARY", C.YELLOW + C.BOLD))
        for port in sorted(results):
            _hit(f"  {port}/tcp", results[port], C.GREEN)
    pause()


def action_pcap_replay() -> None:
    show_banner("PCAP Replay")
    print(color("  ┌─ PCAP REPLAY", C.YELLOW + C.BOLD))
    print()

    if not _has_root():
        _err("Replay requires root."); pause(); return

    fp = Path(_ask("PCAP file path", "capture.pcap"))
    if not fp.exists():
        _err(f"File not found: {fp}"); pause(); return

    try:
        pkts = load_pcap(fp)
    except PcapParseError as exc:
        _err(str(exc)); pause(); return

    _ok(f"Loaded {len(pkts)} packets from {fp}")
    limit   = _ask_int("Max packets to replay (0=all)", 0, 0, 9999)
    delay   = float(_ask("Delay between packets (s)", "0.1"))
    loops   = _ask_int("Repeat loops (1=once)", 1, 1, 999)
    dst_ip  = _ask("Override destination IP (blank=keep original)", "")

    subset = pkts[:limit] if limit else pkts
    sent_total = 0

    try:
        s = _make_raw_socket(socket.IPPROTO_TCP)
    except OSError as exc:
        _err(str(exc)); pause(); return

    for loop in range(loops):
        _info(f"Loop {loop+1}/{loops} — {len(subset)} packets")
        for raw in subset:
            if len(raw) < 20:
                continue
            target = dst_ip or socket.inet_ntoa(raw[16:20])
            try:
                s.sendto(raw, (target, 0))
                sent_total += 1
            except OSError:
                pass
            if delay > 0:
                time.sleep(delay)

    s.close()
    _ok(f"Replay done — {sent_total} packets sent.")
    pause()


def action_fuzzer() -> None:
    show_banner("Protocol Fuzzer")
    print(color("  ┌─ TCP PROTOCOL FUZZER", C.YELLOW + C.BOLD))
    print()
    _warn("Use only against targets you own or have explicit permission to test.")
    print()

    if not _has_root():
        _err("Fuzzer requires root."); pause(); return

    try:
        src_ip = _resolve(_ask("Source IP",        "192.168.1.100"))
        dst_ip = _resolve(_ask("Target IP / host",  "10.0.0.1"))
    except ValueError as exc:
        _err(str(exc)); pause(); return

    dst_port = _ask_int("Target Port",  80, 1, 65535)
    count    = _ask_int("Packet count", 200, 1, 99999)
    delay    = float(_ask("Delay (s)", "0.02"))

    fuzz_tcp(src_ip, dst_ip, dst_port, count, delay)
    pause()
