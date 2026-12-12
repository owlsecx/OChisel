from __future__ import annotations

import os
import socket

def _has_root() -> bool:
    try:
        return os.geteuid() == 0
    except AttributeError:
        # Windows — try opening a raw socket as a proxy test
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_RAW,
                              socket.IPPROTO_TCP)
            s.close()
            return True
        except (PermissionError, OSError):
            return False
    return False
