# hysteria2-lite

[![Protocol tests](https://github.com/shapelq/hysteria2-lite/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/shapelq/hysteria2-lite/actions/workflows/tests.yml)
[![Release](https://img.shields.io/github/v/release/shapelq/hysteria2-lite?color=167D65)](https://github.com/shapelq/hysteria2-lite/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-167D65)](LICENSE)

[English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [Español](README.es.md)

`picoquic` + `picotls` + OpenSSL `libcrypto` 上に純 C で実装した、省メモリ OpenWrt / Linux ルーター（**128–256 MiB RAM・スワップなし**）向けの軽量 Hysteria 2 クライアントです。

**429 KiB バイナリ · ~2–3 MiB RSS · 単一スレッド · 0 GC · ハードウェア AES-128-GCM**

---

## 旧 Go 版 vs `hysteria2-lite`（C 版）

デュアルコア ARMv7 ルーター（`167 MiB` RAM、スワップなし、PPPoE MTU `1492`）、Windows Wi-Fi 6 端末からの実測値：

| 項目 | 旧 Go 版 | `h2-lite`（C） | 改善 |
|---|---:|---:|---:|
| バイナリサイズ（ARMv7） | `18.35 MB` | **`429 KiB`**（`439 KB`） | **42 分の 1** |
| 常駐メモリ (`VmRSS`) | `12.1–15.4 MiB` | **`1.91–3.07 MiB`**（匿名 `~0.68 MiB`） | **4–6 分の 1** |
| ピークメモリ (`VmHWM`) | `20.1 MiB` | **`2.96–3.91 MiB`** | **約 6 分の 1** |
| スレッド数 / GC | `17` / `4 GC / 10s` | **`1` / `0` GC** | STW 停止なし |
| WAN RX 増幅率 | `1.24×`（最大 `2.4×`） | **`1.06–1.08×`** | ほぼ理論下限 |
| 10 MB ダウンロード | `~2.1–2.6 MB/s` | **`3.83 MB/s`**（`30.6 Mbps`） | 高速・安定 |
| `google.com/generate_204` | `1.764 s` | **`0.537 s`** | **3.3 倍高速** |
| `gemini.google.com/app` | `8.474 s` | **`0.962 s`** | **8.8 倍高速** |

![実機での測定結果](docs/benchmarks.svg)

---

## ビルド済みバイナリ（[v2.2.0](https://github.com/shapelq/hysteria2-lite/releases/tag/v2.2.0)）

| アーキテクチャ | ファイル | サイズ | リンク方式 / 対象 |
|---|---|---:|---|
| **ARMv7** (`armv7l`) | `h2-lite-linux-armv7-musleabihf` | `429 KiB` | 動的（`musl` + `libcrypto.so.1.1`、`musl 1.1` 互換層付き）— OpenWrt 21.02 / 22.03 / Nwrt |
| **ARM64** (`aarch64`) | `h2-lite-linux-aarch64-musl-static` | `2.65 MiB` | **完全静的** `musl` + OpenSSL `3.5.10` |
| **x86_64** (`amd64`) | `h2-lite-linux-x86_64-musl-static` | `3.79 MiB` | **完全静的** `musl` + OpenSSL `3.5.10` |
| **MIPS32r2 LE** (`mipsel`) | `h2-lite-linux-mipsel-musl-static` | `3.57 MiB` | **完全静的** `musl` + OpenSSL `3.5.10`（ソフトフロート）— MT7621 ルーター向け |

### ワンライナーインストール / 削除

```sh
# インストール
(f=$(mktemp) || exit 1; trap 'rm -f "$f"' EXIT; curl -fsSL --proto '=https' --proto-redir '=https' -o "$f" https://github.com/shapelq/hysteria2-lite/releases/download/v2.2.0/install.sh && sh "$f")

# 削除（先にプロセスを停止。設定は保持）
(f=$(mktemp) || exit 1; trap 'rm -f "$f"' EXIT; curl -fsSL --proto '=https' --proto-redir '=https' -o "$f" https://github.com/shapelq/hysteria2-lite/releases/download/v2.2.0/uninstall.sh && sh "$f")
```

## 主な機能

- Hysteria 2 v4（QUIC + RFC 9221 Datagram、内蔵最小 HTTP/3 + QPACK 認証）
- `tls.pinSHA256` 証明書ピンニング（`Hysteria-Auth` 送信前に検証）
- SOCKS5 TCP、固定 TCP/UDP 転送、TCP REDIRECT（`SO_ORIGINAL_DST`）、UDP TPROXY（`IP_TRANSPARENT`）
- 単一スレッド `epoll` + `recvmmsg` / `sendmmsg`、双方向バックプレッシャー、16 スロット有界 UDP 再構成
- アイドル自動回収（透過 UDP ソケット 120s / TCP 600s）、指数バックオフ再接続、ハードウェア AES-128-GCM 優先
- **非搭載**: サーバー、TUN、HTTP プロキシ、`obfs`、Brutal、ACME、ACL、IPv6 TPROXY

## クイックスタート & ビルド

[examples/config.example.yaml](examples/config.example.yaml) をコピーして設定し、`h2-lite -c ./config.yaml` で起動します（詳細は `h2-lite -h`）。

```bash
# Linux クロスビルド（Zig 0.15.2 / Perl / Make / Python 3）
bash build_linux.sh <armv7|aarch64|x86_64|mipsel>

# プロトコル単体テスト
zig cc -std=gnu11 -Wall -Wextra -Isrc tests/test_proto.c src/h2_proto.c src/h2_http3.c -o test_proto && ./test_proto
```

Windows では `bash prepare.sh`（Git Bash）→ `./build.ps1 -RebuildDeps`（PowerShell 7）で ARMv7 をビルドできます。**`out/link-stub/` は配備しないでください。**

> **OpenWrt ヒント**: 転送対象の海外 `UDP:443` に `REJECT icmp-port-unreachable` を返すと、ブラウザが即座に単層 HTTP/2 over TCP へフォールバックし、QUIC-over-QUIC の二重カプセル化を回避できます。

## ライセンス

Gemini と OpenAI Codex の支援を受けて作成しました。独自コードは [MIT](LICENSE)、依存ライブラリは各ライセンスに従います。
