from __future__ import annotations

import os
import sys
from pathlib import Path

class C:
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    BOLD    = "\033[1m"
    RESET   = "\033[0m"
    MAGENTA = "\033[95m"
    BLUE    = "\033[94m"
    DIM     = "\033[2m"
    ORANGE  = "\033[38;5;208m"
    PINK    = "\033[38;5;213m"
    TEAL    = "\033[38;5;43m"
    GREY    = "\033[38;5;244m"
    UNDER   = "\033[4m"

    # Disable all colours when piped to file
    @classmethod
    def disable(cls) -> None:
        for attr in dir(cls):
            if not attr.startswith("_") and attr not in ("disable", "enable"):
                if isinstance(getattr(cls, attr), str):
                    setattr(cls, attr, "")

    @classmethod
    def enable(cls) -> None:
        """Re-enable colours (not typically needed)."""
        pass


def _colour_supported() -> bool:
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


if not _colour_supported():
    C.disable()


def color(text: object, clr: str) -> str:
    return clr + str(text) + C.RESET


def clear() -> None:
    os.system("cls" if os.name == "nt" else "clear")


def pause() -> None:
    input(color("\n  [↩] Press Enter to continue …", C.YELLOW))


SEP  = color("─" * 68, C.CYAN)


SEP2 = color("═" * 68, C.YELLOW)


SEP3 = color("┄" * 68, C.GREY)


def _ok  (msg: str) -> None: print(f"  {color('[✔]', C.GREEN)}  {msg}")


def _warn(msg: str) -> None: print(f"  {color('[!]', C.ORANGE)} {msg}")


def _err (msg: str) -> None: print(f"  {color('[✘]', C.RED)}   {msg}")


def _info(msg: str) -> None: print(f"  {color('[*]', C.CYAN)}  {msg}")


def _dbg (msg: str) -> None: print(f"  {color('[~]', C.GREY)}  {msg}", file=sys.stderr)


def _hit(label: str, value: object, col: str = C.WHITE) -> None:
    print(color(f"  {label:<26}", C.DIM) + color(str(value), col))


TOOL       = "OChisel"


VERSION    = "v2.0.0"


DEV        = "khaled.s.haddad"


SITE       = "owlsec.org"


YEAR       = "2026"


REPORT_DIR = Path("ochisel_reports")


def set_no_color(flag: bool = True) -> None:
    global _NO_COLOR
    _NO_COLOR = flag
