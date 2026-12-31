from __future__ import annotations

from .interrupt import single_interrupt
from .main_menu import main_menu
from .terminal_colour_system import C, clear, color

import argparse
import random
import sys
from pathlib import Path

from .icmp_header_builder import build_icmp_packet
from .ipv4_header_builder import build_ip_header
from .packet_container import Packet
from .packet_decoder import decode_packet
from .pcap_import import load_pcap
from .port_scanner import port_scan
from .post_craft_actions import _parse_port_spec
from .privilege_check import _has_root
from .save_export import save_packet
from .sniffer import sniff
from .tcp_header_builder import build_tcp_header
from .terminal_colour_system import DEV, SITE, VERSION
from .transmit_engine import transmit
from .udp_header_builder import build_udp_header

def _cli() -> None:
    ap = argparse.ArgumentParser(
        prog="ochisel",
        description=f"OChisel {VERSION} — Network Packet Crafter",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("-V", "--version", action="version",
                    version=f"OChisel {VERSION} — {DEV} · {SITE}")
    sub = ap.add_subparsers(dest="cmd")

    # syn
    p_syn = sub.add_parser("syn", help="Send a SYN packet")
    p_syn.add_argument("--src",      required=True, help="Source IP")
    p_syn.add_argument("--dst",      required=True, help="Destination IP")
    p_syn.add_argument("--dport",    type=int, default=80)
    p_syn.add_argument("--sport",    type=int, default=0,
                        help="0=random")
    p_syn.add_argument("--count",    type=int, default=1)
    p_syn.add_argument("--delay",    type=float, default=0)
    p_syn.add_argument("--save",     action="store_true")

    # scan
    p_sc = sub.add_parser("scan", help="TCP port scan")
    p_sc.add_argument("--src",       required=True)
    p_sc.add_argument("--dst",       required=True)
    p_sc.add_argument("--ports",     default="common")
    p_sc.add_argument("--threads",   type=int,   default=50)
    p_sc.add_argument("--timeout",   type=float, default=1.5)

    # decode
    p_dc = sub.add_parser("decode", help="Decode a hex string or file")
    grp  = p_dc.add_mutually_exclusive_group(required=True)
    grp.add_argument("--hex",  help="Raw hex string")
    grp.add_argument("--file", help="Path to .bin or .pcap file")

    # sniff
    p_sn = sub.add_parser("sniff", help="Live packet capture")
    p_sn.add_argument("--count",   type=int,   default=20)
    p_sn.add_argument("--timeout", type=float, default=30)
    p_sn.add_argument("--proto",   default=None)
    p_sn.add_argument("--src",     default=None)
    p_sn.add_argument("--dst",     default=None)
    p_sn.add_argument("--port",    type=int, default=0)
    p_sn.add_argument("--save",    action="store_true")

    # craft (build + save, no transmit)
    p_cr = sub.add_parser("craft", help="Build a packet and save (no transmit)")
    p_cr.add_argument("--proto", choices=["tcp", "udp", "icmp"], default="tcp")
    p_cr.add_argument("--src", required=True)
    p_cr.add_argument("--dst", required=True)
    p_cr.add_argument("--sport", type=int, default=0, help="0=random")
    p_cr.add_argument("--dport", type=int, default=80)
    p_cr.add_argument("--flags", default="0x02", help="TCP flags (hex)")
    p_cr.add_argument("--payload", default="", help="ASCII payload")
    p_cr.add_argument("--out", default=None, help="Output .bin path (default: report dir)")

    args = ap.parse_args()

    if args.cmd == "syn":
        sport    = args.sport or random.randint(40000, 60000)
        tcp_hdr  = build_tcp_header(
            args.src, args.dst, sport, args.dport,
            0x02, random.randint(0, 0xFFFFFFFF), 0, 65535, b"")
        ip_hdr   = build_ip_header(args.src, args.dst, 6, len(tcp_hdr))
        raw      = ip_hdr + tcp_hdr
        pkt      = Packet("TCP", args.src, args.dst, raw,
                           [("IP Header", ip_hdr),
                            ("TCP Header", tcp_hdr)])
        if args.save:
            save_packet(pkt, "all")
        sent = transmit(pkt, args.count, args.delay)
        print(f"Sent {sent} SYN packet(s) to {args.dst}:{args.dport}")

    elif args.cmd == "scan":
        ports   = _parse_port_spec(args.ports)
        results = port_scan(args.src, args.dst, ports,
                            args.threads, args.timeout, _has_root())
        for p in sorted(results):
            print(f"{p}/tcp  open  {results[p]}")

    elif args.cmd == "decode":
        if args.hex:
            try:
                raw = bytes.fromhex(args.hex.replace(" ", ""))
            except ValueError as exc:
                sys.exit(f"Invalid hex: {exc}")
            decode_packet(raw)
        else:
            fp = Path(args.file)
            if fp.suffix.lower() == ".pcap":
                pkts = load_pcap(fp)
                if pkts:
                    decode_packet(pkts[0])
            else:
                decode_packet(fp.read_bytes())

    elif args.cmd == "sniff":
        sniff(
            count=args.count,
            proto_filter=args.proto,
            src_filter=args.src,
            dst_filter=args.dst,
            port_filter=args.port or None,
            timeout=args.timeout,
            save_pcap=args.save,
        )

    elif args.cmd == "craft":
        payload = args.payload.encode("utf-8", errors="ignore")
        sport   = args.sport or random.randint(40000, 60000)
        if args.proto == "tcp":
            flags = int(args.flags, 16)
            l4 = build_tcp_header(args.src, args.dst, sport, args.dport,
                                  flags, random.randint(0, 0xFFFFFFFF),
                                  0, 65535, payload)
            ipn, layers = 6, [("TCP Header", l4)]
            ip_hdr = build_ip_header(args.src, args.dst, ipn, len(l4) + len(payload))
            raw    = ip_hdr + l4 + payload
        elif args.proto == "udp":
            l4 = build_udp_header(args.src, args.dst, sport, args.dport, payload)
            ipn, layers = 17, [("UDP Header", l4)]
            ip_hdr = build_ip_header(args.src, args.dst, ipn, len(l4) + len(payload))
            raw    = ip_hdr + l4 + payload
        else:
            l4 = build_icmp_packet(8, 0, 1, 1, payload)
            ipn, layers = 1, [("ICMP", l4)]
            ip_hdr = build_ip_header(args.src, args.dst, ipn, len(l4))
            raw    = ip_hdr + l4
        extra = ([("Payload", payload)]
                 if payload and args.proto != "icmp" else [])
        pkt = Packet(args.proto.upper(), args.src, args.dst, raw,
                     [("IP Header", ip_hdr)] + layers + extra)
        if args.out:
            Path(args.out).write_bytes(raw)
            print(f"Saved {len(raw)} bytes -> {args.out}")
        else:
            save_packet(pkt, "all")
        decode_packet(raw)

    else:
        ap.print_help()


def main() -> None:
    single_interrupt()
    if len(sys.argv) > 1:
        try:
            _cli()
        except KeyboardInterrupt:
            sys.exit(0)
        except Exception as exc:
            sys.exit(f"[ERROR] {exc}")
    else:
        try:
            main_menu()
        except EOFError:
            print(color(f"\n\n  [✔] OChisel closed.  {DEV}  ·  {SITE}\n", C.GREEN))
            sys.exit(0)
        except KeyboardInterrupt:
            clear()
            print(color(f"\n  [!] OChisel interrupted.  {DEV}  ·  {SITE}\n", C.YELLOW))
            sys.exit(0)
