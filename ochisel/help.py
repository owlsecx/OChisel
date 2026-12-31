from __future__ import annotations

from .banner import show_banner
from .terminal_colour_system import C, VERSION, color, pause

_HELP = f"""
  ╔══════════════════════════════════════════════════════════════════╗
  ║                      OChisel — HELP  {VERSION:<6}                   ║
  ╠══════════════════════════════════════════════════════════════════╣
  ║                                                                  ║
  ║  ┌─ MODULES                                                      ║
  ║  │  1  Craft TCP       full TCP/IP builder + flag presets        ║
  ║  │  2  Craft UDP       UDP datagram builder                      ║
  ║  │  3  Craft ICMP      12 ICMP type presets                      ║
  ║  │  4  Craft ARP       ARP request / reply builder               ║
  ║  │  5  Decode Hex      parse hex / .bin / .pcap → field view     ║
  ║  │  6  Quick SYN       fast SYN craft + transmit                 ║
  ║  │  7  Live Sniffer    capture + filter + PCAP save              ║
  ║  │  8  Port Scanner    SYN/connect scan, multi-threaded          ║
  ║  │  9  PCAP Replay     re-transmit packets from .pcap file       ║
  ║  │  A  Protocol Fuzzer randomised TCP mutation testing           ║
  ║                                                                  ║
  ║  ┌─ POST-CRAFT OPTIONS                                           ║
  ║  │  T  Transmit        send via raw socket (needs root)          ║
  ║  │  F  Flood           send N pkts at max speed (needs root)     ║
  ║  │  R  Replay-loop     send in a timed loop (needs root)         ║
  ║  │  S  Save            .bin / .hex / .txt / .pcap / all          ║
  ║                                                                  ║
  ║  ┌─ TCP FLAG PRESETS                                             ║
  ║  │  SYN / SYN-ACK / ACK / FIN-ACK / RST / RST-ACK              ║
  ║  │  PSH-ACK / FIN / URG-PSH-ACK / XMAS / NULL / BOGUS / Custom  ║
  ║                                                                  ║
  ║  ┌─ HEX DUMP LEGEND                                              ║
  ║  │  Orange = IP Header   Cyan    = TCP Header                    ║
  ║  │  Blue   = UDP Header  Magenta = ICMP    Pink = ARP            ║
  ║  │  Dim    = Payload                                             ║
  ║                                                                  ║
  ║  ┌─ REQUIREMENTS                                                 ║
  ║  │  TX / Sniff / Scan / Fuzz : sudo / root                       ║
  ║  │  Dependencies             : standard library only             ║
  ║                                                                  ║
  ║  ┌─ OUTPUT  →  ochisel_reports/                                  ║
  ╚══════════════════════════════════════════════════════════════════╝
"""


def show_help() -> None:
    show_banner("Help")
    print(color(_HELP, C.CYAN))
    pause()
