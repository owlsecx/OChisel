from __future__ import annotations

from .privilege_check import _has_root
from .terminal_colour_system import C, DEV, SEP, SITE, TOOL, VERSION, clear, color

_BANNER_ART = r"""
  ██████╗  ██████╗██╗  ██╗██╗███████╗███████╗██╗
 ██╔═══██╗██╔════╝██║  ██║██║██╔════╝██╔════╝██║
 ██║   ██║██║     ███████║██║███████╗█████╗  ██║
 ██║   ██║██║     ██╔══██║██║╚════██║██╔══╝  ██║
 ╚██████╔╝╚██████╗██║  ██║██║███████║███████╗███████╗
  ╚═════╝  ╚═════╝╚═╝  ╚═╝╚═╝╚══════╝╚══════╝╚══════╝"""


def show_banner(subtitle: str = "Advanced Network Packet Crafter") -> None:
    clear()
    print(color(_BANNER_ART, C.CYAN))
    print(
        color(f"  {TOOL}", C.MAGENTA + C.BOLD)
        + color(f"  —  {subtitle}  {VERSION}", C.WHITE)
    )
    print(color(f"  {DEV}", C.CYAN) + color(f"  ·  {SITE}", C.CYAN))
    root_s = (color("✔ root", C.GREEN) if _has_root()
              else color("✘ not root — TX/sniff disabled", C.DIM))
    print(f"  {root_s}")
    print(SEP)
