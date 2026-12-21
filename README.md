# hysteria2-lite

[![Protocol tests](https://github.com/shapelq/hysteria2-lite/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/shapelq/hysteria2-lite/actions/workflows/tests.yml)
[![Release](https://img.shields.io/github/v/release/shapelq/hysteria2-lite?color=167D65)](https://github.com/shapelq/hysteria2-lite/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-167D65)](LICENSE)

[English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [Español](README.es.md)

A minimal, single-threaded **Hysteria 2 client in pure C** built on `picoquic` + `picotls` + OpenSSL `libcrypto`, engineered for memory-constrained OpenWrt and Linux routers (**128–256 MiB RAM, no swap**).

**429 KiB binary · ~2–3 MiB RSS · 1 thread · 0 GC pauses · Hardware AES-128-GCM**

---

## Go Hysteria 2 vs `hysteria2-lite`

Measured on a dual-core ARMv7 OpenWrt router (`167 MiB` RAM, no swap, `PPPoE MTU 1492`), requests from a Windows Wi-Fi 6 client:

| Metric | Previous Go client | `h2-lite` (C) | Improvement |
|---|---:|---:|---:|
| Binary size (ARMv7) | `18.35 MB` | **`429 KiB`** (`439 KB`) | **42× smaller** |
| Resident RAM (`VmRSS`) | `12.1–15.4 MiB` | **`1.91–3.07 MiB`** (`RssAnon ~0.68 MiB`) | **4–6× lower** |
| Peak RAM (`VmHWM`) | `20.1 MiB` | **`2.96–3.91 MiB`** | **~6× lower** |
| OS threads / GC | `17` threads / `4 GC / 10s` | **`1` thread / `0` GC** | No STW pauses |
| WAN RX amplification | `1.24×` (burst `2.4×`) | **`1.06–1.08×`** | Near wire minimum |
| 10 MB download | `~2.1–2.6 MB/s` | **`3.83 MB/s`** (`30.6 Mbps`) | Faster & smoother |
| `google.com/generate_204` | `1.764 s` | **`0.537 s`** | **3.3× faster** |
| `gemini.google.com/app` | `8.474 s` | **`0.962 s`** | **8.8× faster** |

![Local benchmarks](docs/benchmarks.svg)

*Benchmarks recorded Dec 19, 2026 (v2 + UDP tuning vs previous Go build). A 42-hour soak on v2.1 recorded zero new OOM kills and `+0` `Udp RcvbufErrors` across >8.3M datagrams.*

---

## Prebuilt Releases ([v2.2.0](https://github.com/shapelq/hysteria2-lite/releases/tag/v2.2.0))

| Architecture | File | Size | Linking & Compatibility |
|---|---|---:|---|
| **ARMv7** (`armv7l`) | `h2-lite-linux-armv7-musleabihf` | `429 KiB` | Dynamic (`musl` + `libcrypto.so.1.1`), includes `musl 1.1` `time64` shim — OpenWrt 21.02 / 22.03 / Nwrt |
| **ARM64** (`aarch64`) | `h2-lite-linux-aarch64-musl-static` | `2.65 MiB` | **Static** `musl` + OpenSSL `3.5.10` — zero runtime dependencies |
| **x86_64** (`amd64`) | `h2-lite-linux-x86_64-musl-static` | `3.79 MiB` | **Static** `musl` + OpenSSL `3.5.10` — zero runtime dependencies |
| **MIPS32r2 LE** (`mipsel`) | `h2-lite-linux-mipsel-musl-static` | `3.57 MiB` | **Static** `musl` + OpenSSL `3.5.10` (soft-float) — MT7621 routers (K2P, CR660x, RM2100, Newifi D2) |

### One-line Install / Uninstall

Run as `root` on OpenWrt/Linux (requires `curl` and BusyBox). The installer detects your architecture (including `mips` vs `mipsel` ELF byte order), verifies the pinned SHA-256 digest, runs `-h`, and installs `/usr/bin/h2-lite` only.

```sh
# Install
(f=$(mktemp) || exit 1; trap 'rm -f "$f"' EXIT; curl -fsSL --proto '=https' --proto-redir '=https' -o "$f" https://github.com/shapelq/hysteria2-lite/releases/download/v2.2.0/install.sh && sh "$f")

# Uninstall (stop the service first; keeps your config)
(f=$(mktemp) || exit 1; trap 'rm -f "$f"' EXIT; curl -fsSL --proto '=https' --proto-redir '=https' -o "$f" https://github.com/shapelq/hysteria2-lite/releases/download/v2.2.0/uninstall.sh && sh "$f")
```

---

## Features & Scope

**Included**
- Hysteria 2 v4 over QUIC + RFC 9221 Datagrams (minimal built-in HTTP/3 + QPACK auth, no `nghttp3`)
- Leaf certificate **SHA-256 pinning** (`tls.pinSHA256`) verified *before* sending `Hysteria-Auth`
- **SOCKS5 TCP**, fixed **`tcpForwarding` / `udpForwarding`**, **`tcpRedirect`** (`SO_ORIGINAL_DST`), **`udpTProxy`** (`IP_TRANSPARENT`)
- Single-threaded `epoll` + batched `recvmmsg` / `sendmmsg` with immediate ACK flush
- Bidirectional backpressure (`EPOLLIN` pause + `picoquic_set_app_flow_control`) and bounded 16-slot UDP defragmenter
- Automatic idle reaping (120s transparent UDP reply sockets, 600s stale TCP connections) & exponential reconnect backoff
- Hardware **AES-128-GCM** default (plus `-cipher chacha20|auto`), `-cc bbr|cubic`, `-mtu`, `-max-dgram`, `-stream-win`, `-conn-win`, `-pin-cpu`

**Intentionally omitted (to stay tiny)**
- Server mode, TUN, HTTP proxy, `obfs` (Salamander/Gecko), Brutal fixed-rate CC (`Hysteria-CC-RX: 0` only), ACME/TLS cert management, ACL engine, IPv6 TPROXY.

---

## Quick Start

Copy [examples/config.example.yaml](examples/config.example.yaml) outside the repo and fill in your server, auth secret, SNI, and leaf certificate DER SHA-256 pin:

```sh
chmod 600 config.yaml
h2-lite -c ./config.yaml
```

Common tuning flags for low-memory routers (run `h2-lite -h` for all options):

```sh
h2-lite -c /etc/h2-lite.yaml \
  -cipher aes128 -cc bbr -pin-cpu 1 \
  -mtu 1464 -batch 16 \
  -stream-win 1048576 -conn-win 2097152
```

> **OpenWrt TPROXY tip:** Reject proxied **UDP:443** (non-domestic) with `icmp-port-unreachable` so browsers immediately fall back to HTTP/2 over TCP inside the single outer Hysteria 2 QUIC tunnel instead of running QUIC-over-QUIC double encapsulation. Leave DNS and game UDP ports untouched.

Firewall rules, policy routing, DNS split-routing, and service supervision (`procd` / cron watchdog) are managed by the host OS.

---

## Build from Source

### Linux (all 4 architectures, via Zig `0.15.2`)

Requires Zig `0.15.2`, Perl, Make, and Python 3:

```bash
bash build_linux.sh armv7    # dynamic libcrypto.so.1.1 (Cortex-A7)
bash build_linux.sh aarch64  # static musl + OpenSSL 3.5.10
bash build_linux.sh x86_64   # static musl + OpenSSL 3.5.10
bash build_linux.sh mipsel   # static musl + OpenSSL 3.5.10 (mips32r2 soft-float)
```

Releases are built and published automatically by [.github/workflows/release.yml](.github/workflows/release.yml) on `v*` tags.

### Windows (ARMv7 cross-compile)

Requires Git for Windows (Bash + Perl), PowerShell 7, Zig `0.15.2`, and `uv` in `PATH`:

```bash
# Git Bash
bash prepare.sh
```

```powershell
# PowerShell 7
./build.ps1 -RebuildDeps
```

Deploy only `out/h2-lite`. **Never deploy placeholder stubs in `out/link-stub/`.**

### Protocol Unit Tests

Runs automatically on push/PR via [.github/workflows/tests.yml](.github/workflows/tests.yml), or locally offline:

```sh
zig cc -std=gnu11 -Wall -Wextra -Isrc tests/test_proto.c src/h2_proto.c src/h2_http3.c -o test_proto
./test_proto
```

---

## Repository Layout

```text
├── src/                  # Core C client (config, HTTP/3 auth, H2 framing, epoll loop)
├── build_shims/          # musl 1.1 time64 compat, OpenSSL 1.1.1q symbol list, smoke test
├── tests/                # Protocol & installer tests
├── examples/             # Sanitized YAML config template
├── docs/                 # Benchmark chart (SVG)
├── build_linux.sh        # Multi-arch Linux cross-build script
├── prepare.sh            # Pinned upstream fetcher & ARM header generator
├── build_deps.ps1 / build.ps1  # Windows ARMv7 build scripts
├── check_elf.py          # Automated ELF / ABI / time64 / symbol verifier
├── install.sh / uninstall.sh   # Multi-arch installer templates
└── .github/workflows/    # CI tests & automated multi-arch release
```

## Notes & License

- Built with assistance from Gemini and OpenAI Codex.
- Intended for personal, lawful networking and protocol research.
- Redact secrets, IPs, certificate pins, and local paths before opening issues.
- Original code is [MIT licensed](LICENSE). Third-party dependencies (`picoquic`, `picotls`, `OpenSSL`) retain their respective licenses.
