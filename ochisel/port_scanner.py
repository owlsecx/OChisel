from __future__ import annotations

import contextlib
import random
import socket
import struct
import threading
import time
from typing import Dict, List

from .ipv4_header_builder import build_ip_header
from .tcp_header_builder import build_tcp_header
from .terminal_colour_system import C, SEP3, _info, _ok, color
from .transmit_engine import _make_raw_socket

_COMMON_PORTS: Dict[int, str] = {
    21: "FTP",   22: "SSH",    23: "Telnet",  25: "SMTP",
    53: "DNS",   80: "HTTP",   110: "POP3",   143: "IMAP",
    443: "HTTPS",445: "SMB",  3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt", 27017: "MongoDB",
}


_scan_lock  = threading.Lock()


_open_ports: List[int] = []


def _tcp_syn_probe(
    src_ip:  str,
    dst_ip:  str,
    port:    int,
    timeout: float = 1.5,
) -> bool:
    """Send a SYN, return True if SYN-ACK received."""
    src_port = random.randint(40000, 60000)
    seq      = random.randint(0, 0xFFFFFFFF)
    tcp_hdr  = build_tcp_header(src_ip, dst_ip, src_port, port,
                                 0x02, seq, 0, 65535, b"")
    ip_hdr   = build_ip_header(src_ip, dst_ip, 6, len(tcp_hdr),
                                dont_frag=True)
    raw      = ip_hdr + tcp_hdr
    result   = False

    try:
        s_tx = _make_raw_socket(socket.IPPROTO_TCP)
        s_rx = socket.socket(socket.AF_INET, socket.SOCK_RAW,
                             socket.IPPROTO_TCP)
        s_rx.settimeout(timeout)
        s_tx.sendto(raw, (dst_ip, 0))

        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                resp, _ = s_rx.recvfrom(1024)
            except socket.timeout:
                break
            if len(resp) < 40:
                continue
            ihl = (resp[0] & 0x0F) * 4
            if len(resp) < ihl + 20:
                continue
            r_sp, r_dp, r_seq, r_ack, _, r_flags, _, _, _ = \
                struct.unpack("!HHLLBBHHH", resp[ihl:ihl+20])
            if (r_sp == port and r_dp == src_port
                    and r_flags & 0x12 == 0x12):  # SYN-ACK
                result = True
                # Send RST to clean up
                rst = build_tcp_header(
                    src_ip, dst_ip, src_port, port,
                    0x04, r_ack, r_seq + 1, 0, b"")
                rst_ip = build_ip_header(src_ip, dst_ip, 6, len(rst))
                with contextlib.suppress(OSError):
                    s_tx.sendto(rst_ip + rst, (dst_ip, 0))
                break

    except OSError:
        pass
    finally:
        with contextlib.suppress(Exception):
            s_tx.close()
            s_rx.close()

    return result


def _connect_probe(dst_ip: str, port: int,
                   timeout: float = 1.5) -> bool:
    """TCP connect probe (fallback when not root)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        try:
            s.connect((dst_ip, port))
            return True
        except (socket.timeout, ConnectionRefusedError, OSError):
            return False


def _scan_worker(
    src_ip: str,
    dst_ip: str,
    port:   int,
    use_syn: bool,
    timeout: float,
    results: Dict[int, str],
) -> None:
    if use_syn:
        open_ = _tcp_syn_probe(src_ip, dst_ip, port, timeout)
    else:
        open_ = _connect_probe(dst_ip, port, timeout)

    if open_:
        svc = _COMMON_PORTS.get(port, "unknown")
        with _scan_lock:
            results[port] = svc
            _ok(f"Port {color(str(port), C.GREEN)}/{color('tcp', C.DIM)}"
                f"  open  {color(svc, C.CYAN)}")


def port_scan(
    src_ip:   str,
    dst_ip:   str,
    ports:    List[int],
    threads:  int   = 50,
    timeout:  float = 1.5,
    use_syn:  bool  = True,
) -> Dict[int, str]:
    """
    Multi-threaded SYN / connect scanner.
    Returns {port: service_name} for open ports.
    """
    results: Dict[int, str] = {}
    mode    = color("SYN", C.RED) if use_syn else color("Connect", C.YELLOW)
    _info(f"Scanning {color(dst_ip, C.CYAN)}  "
          f"{len(ports)} ports  [{mode} scan]  threads={threads}")
    print(SEP3)

    sem     = threading.Semaphore(threads)
    workers = []

    def _w(port: int) -> None:
        with sem:
            _scan_worker(src_ip, dst_ip, port, use_syn, timeout, results)

    start = time.time()
    for p in ports:
        t = threading.Thread(target=_w, args=(p,), daemon=True)
        workers.append(t)
        t.start()

    for t in workers:
        t.join()

    elapsed = time.time() - start
    print(SEP3)
    _ok(f"Scan complete — {len(results)} open / {len(ports)} total  "
        f"({elapsed:.2f}s)")
    return results
