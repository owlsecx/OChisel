from __future__ import annotations

from datetime import datetime
from typing import Dict, List, Optional, Tuple

class Packet:
    """Immutable container for a crafted/captured packet."""

    __slots__ = (
        "protocol", "src_ip", "dst_ip", "raw",
        "layers", "ts", "size", "meta",
    )

    def __init__(
        self,
        protocol: str,
        src_ip: str,
        dst_ip: str,
        raw: bytes,
        layers: List[Tuple[str, bytes]],
        meta: Optional[Dict] = None,
    ) -> None:
        self.protocol = protocol
        self.src_ip   = src_ip
        self.dst_ip   = dst_ip
        self.raw      = raw
        self.layers   = layers
        self.ts       = datetime.now().strftime("%H:%M:%S.%f")[:-3]
        self.size     = len(raw)
        self.meta     = meta or {}
