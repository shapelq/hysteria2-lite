# hysteria2-lite

[![Protocol tests](https://github.com/shapelq/hysteria2-lite/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/shapelq/hysteria2-lite/actions/workflows/tests.yml)
[![Release](https://img.shields.io/github/v/release/shapelq/hysteria2-lite?color=167D65)](https://github.com/shapelq/hysteria2-lite/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-167D65)](LICENSE)

[English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [Español](README.es.md)

Cliente **Hysteria 2 minimalista en C puro** (`picoquic` + `picotls` + OpenSSL `libcrypto`) diseñado para routers OpenWrt y Linux con poca memoria (**128–256 MiB de RAM, sin swap**).

**Binario de 429 KiB · ~2–3 MiB RSS · 1 hilo · 0 GC · AES-128-GCM por hardware**

---

## Go Hysteria 2 vs `hysteria2-lite` (C)

Medido en un router ARMv7 de doble núcleo (`167 MiB` RAM, sin swap, PPPoE MTU `1492`) desde un cliente Windows Wi-Fi 6:

| Métrica | Cliente Go anterior | `h2-lite` (C) | Mejora |
|---|---:|---:|---:|
| Tamaño del binario (ARMv7) | `18.35 MB` | **`429 KiB`** (`439 KB`) | **42× más pequeño** |
| Memoria residente (`VmRSS`) | `12.1–15.4 MiB` | **`1.91–3.07 MiB`** (`RssAnon ~0.68 MiB`) | **4–6× menor** |
| Memoria pico (`VmHWM`) | `20.1 MiB` | **`2.96–3.91 MiB`** | **~6× menor** |
| Hilos OS / GC | `17` / `4 GC / 10s` | **`1` / `0` GC** | Sin pausas STW |
| Amplificación WAN RX | `1.24×` (pico `2.4×`) | **`1.06–1.08×`** | Casi mínimo teórico |
| Descarga de 10 MB | `~2.1–2.6 MB/s` | **`3.83 MB/s`** (`30.6 Mbps`) | Más rápido y estable |
| `google.com/generate_204` | `1.764 s` | **`0.537 s`** | **3.3× más rápido** |
| `gemini.google.com/app` | `8.474 s` | **`0.962 s`** | **8.8× más rápido** |

![Mediciones locales](docs/benchmarks.svg)

---

## Binarios precompilados ([v2.2.0](https://github.com/shapelq/hysteria2-lite/releases/tag/v2.2.0))

| Arquitectura | Archivo | Tamaño | Enlazado / Destino |
|---|---|---:|---|
| **ARMv7** (`armv7l`) | `h2-lite-linux-armv7-musleabihf` | `429 KiB` | Dinámico (`musl` + `libcrypto.so.1.1`, shim `musl 1.1`) — OpenWrt 21.02 / 22.03 / Nwrt |
| **ARM64** (`aarch64`) | `h2-lite-linux-aarch64-musl-static` | `2.65 MiB` | **Estático** `musl` + OpenSSL `3.5.10` |
| **x86_64** (`amd64`) | `h2-lite-linux-x86_64-musl-static` | `3.79 MiB` | **Estático** `musl` + OpenSSL `3.5.10` |
| **MIPS32r2 LE** (`mipsel`) | `h2-lite-linux-mipsel-musl-static` | `3.57 MiB` | **Estático** `musl` + OpenSSL `3.5.10` (soft-float) — routers MT7621 |

### Instalación / desinstalación en una línea

```sh
# Instalar
(f=$(mktemp) || exit 1; trap 'rm -f "$f"' EXIT; curl -fsSL --proto '=https' --proto-redir '=https' -o "$f" https://github.com/shapelq/hysteria2-lite/releases/download/v2.2.0/install.sh && sh "$f")

# Desinstalar (detén el servicio antes; conserva la configuración)
(f=$(mktemp) || exit 1; trap 'rm -f "$f"' EXIT; curl -fsSL --proto '=https' --proto-redir '=https' -o "$f" https://github.com/shapelq/hysteria2-lite/releases/download/v2.2.0/uninstall.sh && sh "$f")
```

## Características principales

- Hysteria 2 v4 (QUIC + RFC 9221 Datagram, autenticación HTTP/3 + QPACK mínima integrada)
- Pinning SHA-256 del certificado hoja (`tls.pinSHA256`) verificado antes de enviar `Hysteria-Auth`
- SOCKS5 TCP, reenvío fijo TCP/UDP, TCP REDIRECT (`SO_ORIGINAL_DST`), UDP TPROXY (`IP_TRANSPARENT`)
- `epoll` en un solo hilo + `recvmmsg` / `sendmmsg`, contrapresión bidireccional y reensamblado UDP acotado (16 ranuras)
- Limpieza de inactivos (sockets UDP TPROXY 120s / TCP 600s), reconexión con backoff exponencial y AES-128-GCM por hardware
- **Excluido**: servidor, TUN, proxy HTTP, `obfs`, Brutal, ACME, ACL, IPv6 TPROXY

## Inicio rápido y compilación

Copia [examples/config.example.yaml](examples/config.example.yaml), completa tus datos y ejecuta `h2-lite -c ./config.yaml` (opciones con `h2-lite -h`).

```bash
# Compilación cruzada en Linux (Zig 0.15.2 / Perl / Make / Python 3)
bash build_linux.sh <armv7|aarch64|x86_64|mipsel>

# Pruebas de protocolo
zig cc -std=gnu11 -Wall -Wextra -Isrc tests/test_proto.c src/h2_proto.c src/h2_http3.c -o test_proto && ./test_proto
```

En Windows: `bash prepare.sh` (Git Bash) → `./build.ps1 -RebuildDeps` (PowerShell 7). **No despliegues `out/link-stub/`.**

> **Consejo OpenWrt**: Rechazar `UDP:443` extranjero con `icmp-port-unreachable` evita el doble encapsulado QUIC-over-QUIC y hace que los navegadores cambien al instante a HTTP/2 sobre TCP.

## Licencia

Desarrollado con ayuda de Gemini y OpenAI Codex. El código original usa la [licencia MIT](LICENSE). Cada dependencia conserva su licencia.
