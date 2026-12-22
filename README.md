<h1 align="center">🦉 OChisel</h1>

<p align="center"><b>Network Packet Crafter & Decoder</b><br/>
TCP · UDP · ICMP · ARP — craft, decode, sniff, SYN-scan, PCAP replay, fuzz, checksum lab</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-ONet-0a0a0a?style=flat-square&labelColor=b30000" alt="Category ONet"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000" alt="Deps stdlib only"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OChisel/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Send, scan or sniff only on networks you own or are authorised to test. Transmitting raw packets typically needs root. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OChisel is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OChisel builds and dissects network packets by hand. It crafts IPv4 / TCP / UDP
/ ICMP / ARP headers with correct checksums, decodes a hex string or `.bin` /
`.pcap` back into a labelled breakdown, sniffs live traffic, runs a threaded SYN
port scan, replays PCAPs, fuzzes protocol fields, and has a checksum lab.

---

## 💭 Why I built this

Understanding a protocol means building the bytes yourself and watching the
checksum math work out — but Scapy is a big dependency and overkill for "make me
one SYN with these fields" or "what is this hex packet". I wanted a dependency-
free crafter that assembles the headers, gets the checksums right, decodes a hex
blob into a readable breakdown, and can also sniff / scan / replay when I have
the privileges — all in one tool. That is OChisel.

---

## ✨ Features

- **Craft** IPv4 / TCP / UDP / ICMP / ARP with correct checksums
- **Decode** a hex string or `.bin` / `.pcap` into a labelled breakdown
- **Sniffer**, threaded **SYN port scanner**, **PCAP import/replay**
- **Protocol fuzzer** and a **checksum lab**
- Save / export crafted packets; hex-dump view
- Interactive menu + non-interactive CLI (`syn`, `scan`, `decode`, `sniff`, …)

---

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: no Python needed
- From source: Python 3.8+ (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OChisel` from the
[v1.0 release](https://github.com/owlsecx/OChisel/releases/tag/v1.0):

```bash
chmod +x OChisel
./OChisel --help
```

**From source:**

```bash
git clone https://github.com/owlsecx/OChisel.git
cd OChisel
python3 -m ochisel --help        # run in place
pip install .                  # or install the `OChisel` command
```

---

## 🚀 Usage

```bash
OChisel                                      # interactive menu
OChisel decode --hex 4500003c...             # decode a packet (offline)
sudo OChisel syn --src 10.0.0.1 --dst 10.0.0.2 --dport 80
sudo OChisel scan --src 10.0.0.1 --dst 10.0.0.2 --ports common
OChisel --version            # print version and exit
```

`--help` lists every option.

---

## 🗂️ Project layout

A Python package (`ochisel/`):

```
LICENSE
README.md
pyproject.toml
.gitignore
OChisel.desktop
ochisel/
ochisel/__init__.py
ochisel/__main__.py
ochisel/arp_packet_builder.py
ochisel/banner.py
ochisel/cli_argument_parser_non_interactive_batch_mode.py
ochisel/help.py
ochisel/hex_dump.py
ochisel/icmp_header_builder.py
ochisel/input_helpers.py
ochisel/ipv4_header_builder.py
ochisel/main_menu.py
ochisel/packet_container.py
ochisel/packet_decoder.py
ochisel/payload_helper_shared_by_tcp_udp_actions.py
ochisel/pcap_import.py
ochisel/port_scanner.py
ochisel/post_craft_actions.py
ochisel/privilege_check.py
ochisel/protocol_fuzzer.py
ochisel/save_export.py
ochisel/sniffer.py
ochisel/tcp_header_builder.py
ochisel/terminal_colour_system.py
ochisel/transmit_engine.py
ochisel/udp_header_builder.py
```

---

## 🔍 Transparency

OChisel is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** It uses only the Python standard library.
Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OChisel/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
