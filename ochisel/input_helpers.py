from __future__ import annotations

import socket

from .terminal_colour_system import C, color

def _ask(prompt: str, default: str = "") -> str:
    suffix = color(f" [{default}]", C.DIM) if default else ""
    try:
        raw = input(
            color(f"  [»] {prompt}", C.CYAN) + suffix + color(": ", C.CYAN)
        ).strip()
    except EOFError:
        return default
    return raw if raw else default


def _ask_int(prompt: str, default: int,
             lo: int = 0, hi: int = 65535) -> int:
    raw = _ask(prompt, str(default))
    try:
        v = int(raw, 0)           # supports 0x… hex literals
        return max(lo, min(hi, v))
    except ValueError:
        return default


def _ask_bool(prompt: str, default: bool = False) -> bool:
    d = "Y/n" if default else "y/N"
    raw = _ask(f"{prompt} ({d})", "").lower()
    if raw in ("y", "yes"):
        return True
    if raw in ("n", "no"):
        return False
    return default


def _valid_ipv4(ip: str) -> bool:
    try:
        socket.inet_pton(socket.AF_INET, ip)
        return True
    except (socket.error, OSError):
        return False


def _valid_ipv6(ip: str) -> bool:
    try:
        socket.inet_pton(socket.AF_INET6, ip)
        return True
    except (socket.error, OSError):
        return False


def _resolve(host: str) -> str:
    """Resolve hostname to IPv4; return as-is if already an IP."""
    if _valid_ipv4(host):
        return host
    try:
        return socket.gethostbyname(host)
    except socket.gaierror as exc:
        raise ValueError(f"Cannot resolve '{host}': {exc}") from exc


def _checksum(data: bytes) -> int:
    """RFC-1071 16-bit one's-complement checksum."""
    if len(data) % 2:
        data += b"\x00"
    acc = sum(
        (data[i] << 8) | data[i + 1]
        for i in range(0, len(data), 2)
    )
    acc = (acc >> 16) + (acc & 0xFFFF)
    acc += acc >> 16
    return ~acc & 0xFFFF
