from __future__ import annotations

from .input_helpers import _ask, _ask_int
from .terminal_colour_system import C, VERSION, _err, color

def _ask_payload() -> bytes:
    print()
    print(f"  {color('[1]', C.GREEN)} Empty")
    print(f"  {color('[2]', C.GREEN)} Repeating 'A' × N bytes")
    print(f"  {color('[3]', C.GREEN)} Custom ASCII string")
    print(f"  {color('[4]', C.GREEN)} Hex bytes  (e.g. deadbeef)")
    print(f"  {color('[5]', C.GREEN)} HTTP GET request")
    print(f"  {color('[6]', C.GREEN)} DNS query (example.com A)")
    pc = _ask("Payload type", "1")

    if pc == "2":
        n = _ask_int("Size (bytes)", 10, 0, 1400)
        return b"A" * n
    if pc == "3":
        raw_p = _ask("String", "Hello, OChisel!")
        return raw_p.encode("utf-8", errors="ignore")
    if pc == "4":
        raw_h = _ask("Hex bytes", "deadbeef").replace(" ", "")
        try:
            return bytes.fromhex(raw_h)
        except ValueError:
            _err("Invalid hex — using empty payload.")
            return b""
    if pc == "5":
        host = _ask("Host header", "example.com")
        path = _ask("Path",        "/")
        return (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"User-Agent: OChisel/{VERSION}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode()
    if pc == "6":
        # Minimal DNS query for example.com A record
        return (
            b"\x00\x01"             # Transaction ID
            b"\x01\x00"             # Flags: standard query
            b"\x00\x01"             # Questions: 1
            b"\x00\x00\x00\x00\x00\x00"
            b"\x07example\x03com\x00"
            b"\x00\x01\x00\x01"     # Type A, Class IN
        )
    return b""
