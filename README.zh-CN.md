# hysteria2-lite

[![Protocol tests](https://github.com/shapelq/hysteria2-lite/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/shapelq/hysteria2-lite/actions/workflows/tests.yml)
[![Release](https://img.shields.io/github/v/release/shapelq/hysteria2-lite?color=167D65)](https://github.com/shapelq/hysteria2-lite/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-167D65)](LICENSE)

[English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [Español](README.es.md)

**纯 C 编写的极简 Hysteria 2 客户端**（基于 `picoquic` + `picotls` + OpenSSL `libcrypto`），专为 **128–256 MiB 内存、无 Swap** 的 OpenWrt / 老旧硬路由打造。

**429 KiB 体积 · ~2–3 MiB 常驻内存 · 单线程 epoll · 0 GC · 硬件 AES-128-GCM**

---

## 旧 Go 版 vs `hysteria2-lite`（C 版）

实测环境：双核 ARMv7 OpenWrt 路由（`167 MiB` RAM、无 Swap、PPPoE MTU `1492`），请求由 Windows Wi-Fi 6 终端发起：

| 指标 | 旧 Go 版 Hysteria 2 | `h2-lite`（纯 C） | 提升幅度 |
|---|---:|---:|---:|
| 二进制体积（ARMv7） | `18.35 MB` | **`429 KiB`**（`439 KB`） | **缩小 42 倍** |
| 常驻内存 (`VmRSS`) | `12.1–15.4 MiB` | **`1.91–3.07 MiB`**（匿名堆 `~0.68 MiB`） | **降低 4–6 倍** |
| 峰值内存 (`VmHWM`) | `20.1 MiB` | **`2.96–3.91 MiB`** | **降低 ~6 倍** |
| 线程数 / GC | `17` 线程 / 每 10 秒 `4` 次 GC | **`1` 线程 / `0` GC** | 无 STW 停顿 |
| WAN RX 放大率 | `1.24×`（突发 `2.4×`） | **`1.06–1.08×`** | 接近协议理论下限 |
| 10 MB 单流下载 | `~2.1–2.6 MB/s` | **`3.83 MB/s`**（`30.6 Mbps`） | 更快更稳 |
| `google.com/generate_204` | `1.764 s` | **`0.537 s`** | **快 3.3 倍** |
| `gemini.google.com/app` | `8.474 s` | **`0.962 s`** | **快 8.8 倍** |

![本地实测对比](docs/benchmarks.svg)

*数据记录于 2026-12-19（v2 + UDP 调优 vs 旧 Go 版）。v2.1 连续稳定运行 42 小时：0 新增 OOM，跨 830 万+ 数据报 `Udp RcvbufErrors` 增量 `+0`。*

---

## 预编译下载（[v2.2.0](https://github.com/shapelq/hysteria2-lite/releases/tag/v2.2.0)）

| 架构 | 文件名 | 大小 | 链接方式与适用设备 |
|---|---|---:|---|
| **ARMv7** (`armv7l`) | `h2-lite-linux-armv7-musleabihf` | `429 KiB` | 动态链接（`musl` + `libcrypto.so.1.1`），含 `musl 1.1` `time64` 兼容层 —— OpenWrt 21.02 / 22.03 / Nwrt |
| **ARM64** (`aarch64`) | `h2-lite-linux-aarch64-musl-static` | `2.65 MiB` | **全静态** `musl` + OpenSSL `3.5.10`，零运行库依赖 |
| **x86_64** (`amd64`) | `h2-lite-linux-x86_64-musl-static` | `3.79 MiB` | **全静态** `musl` + OpenSSL `3.5.10`，零运行库依赖 |
| **MIPS32r2 小端** (`mipsel`) | `h2-lite-linux-mipsel-musl-static` | `3.57 MiB` | **全静态** `musl` + OpenSSL `3.5.10`（软浮点）—— MT7621 路由（K2P / CR660x / RM2100 / Newifi D2 等） |

### 一键安装 / 卸载

以 `root` 执行（需 `curl` 与 BusyBox）。脚本自动识别架构（会读取 ELF 字节序区分 `mips` / `mipsel`）、校验内置 SHA-256 并试运行 `-h`，仅安装 `/usr/bin/h2-lite`：

```sh
# 安装
(f=$(mktemp) || exit 1; trap 'rm -f "$f"' EXIT; curl -fsSL --proto '=https' --proto-redir '=https' -o "$f" https://github.com/shapelq/hysteria2-lite/releases/download/v2.2.0/install.sh && sh "$f")

# 卸载（先停止进程，保留配置文件）
(f=$(mktemp) || exit 1; trap 'rm -f "$f"' EXIT; curl -fsSL --proto '=https' --proto-redir '=https' -o "$f" https://github.com/shapelq/hysteria2-lite/releases/download/v2.2.0/uninstall.sh && sh "$f")
```

---

## 功能与取舍

**已实现**
- Hysteria 2 v4（QUIC + RFC 9221 Datagram），内置极简 HTTP/3 + QPACK 认证（无需 `nghttp3`）
- **证书 SHA-256 指纹锁定**（`tls.pinSHA256`），校验不通过绝不发送 `Hysteria-Auth`
- **SOCKS5 TCP**、固定 **`tcpForwarding` / `udpForwarding`**、**`tcpRedirect`**（`SO_ORIGINAL_DST`）、**`udpTProxy`**（`IP_TRANSPARENT`）
- 单线程 `epoll` + `recvmmsg` / `sendmmsg` 批处理，每批收完立即回 ACK
- **双向背压**（上行摘 `EPOLLIN`，下行配合 `picoquic_set_app_flow_control`）与 16 槽有界 UDP 分片重组
- 空闲自动回收（透明 UDP 回复套接字 120s、闲置 LAN TCP 600s）与指数退避自动重连
- 默认硬件 **AES-128-GCM**（可选 `-cipher chacha20|auto`），支持 `-cc bbr|cubic`、`-mtu`、`-max-dgram`、`-stream-win`、`-conn-win`、`-pin-cpu`

**故意砍掉（保持极简）**
- 服务端、TUN、HTTP 代理、`obfs`（Salamander/Gecko）、Brutal 强发（仅发送 `Hysteria-CC-RX: 0`）、ACME 证书、ACL、IPv6 TPROXY。

---

## 快速上手

复制 [examples/config.example.yaml](examples/config.example.yaml) 到仓库外，填入服务器、认证串、SNI 及叶证书 DER 的 SHA-256 指纹：

```sh
chmod 600 config.yaml
h2-lite -c ./config.yaml
```

低内存双核路由常用参数（完整选项见 `h2-lite -h`）：

```sh
h2-lite -c /etc/h2-lite.yaml \
  -cipher aes128 -cc bbr -pin-cpu 1 \
  -mtu 1464 -batch 16 \
  -stream-win 1048576 -conn-win 2097152
```

> **OpenWrt 透明代理小技巧**：对代理侧的 **非国内 `UDP:443`** 返回 `REJECT icmp-port-unreachable`，让浏览器立刻无感回退到单层 H2 内的 TCP/HTTP2，避免 QUIC-over-QUIC 双层封装与分片损耗（国内 `UDP:443` 及游戏/DNS UDP 端口保持不变）。

防火墙规则、策略路由、DNS 分流与 `procd` / cron 探活由宿主系统管理。

---

## 从源码构建

### Linux（全 4 架构交叉编译，基于 Zig `0.15.2`）

依赖 Zig `0.15.2`、Perl、Make 与 Python 3：

```bash
bash build_linux.sh armv7    # 动态链接 libcrypto.so.1.1（Cortex-A7）
bash build_linux.sh aarch64  # 静态链接 musl + OpenSSL 3.5.10
bash build_linux.sh x86_64   # 静态链接 musl + OpenSSL 3.5.10
bash build_linux.sh mipsel   # 静态链接 musl + OpenSSL 3.5.10（mips32r2 软浮点）
```

推送 `v*` 标签后，[.github/workflows/release.yml](.github/workflows/release.yml) 会自动构建并发布 4 架构包及 `SHA256SUMS.txt`。

### Windows（交叉编译 ARMv7）

需在 `PATH` 中备好 Git for Windows（Bash + Perl）、PowerShell 7、Zig `0.15.2` 与 `uv`：

```bash
# Git Bash
bash prepare.sh
```

```powershell
# PowerShell 7
./build.ps1 -RebuildDeps
```

仅拷贝 `out/h2-lite`，**切勿部署 `out/link-stub/` 中的链接占位库**。

### 协议单元测试

Push / PR 由 [.github/workflows/tests.yml](.github/workflows/tests.yml) 自动执行；本地也可离线运行：

```sh
zig cc -std=gnu11 -Wall -Wextra -Isrc tests/test_proto.c src/h2_proto.c src/h2_http3.c -o test_proto
./test_proto
```

---

## 仓库结构

```text
├── src/                        # 核心 C 源码（配置、HTTP/3 认证、H2 帧、epoll 主循环）
├── build_shims/                # musl 1.1 time64 兼容层、OpenSSL 1.1.1q 符号表与冒烟程序
├── tests/                      # 协议与安装脚本测试
├── examples/                   # 已脱敏的配置示例
├── docs/                       # 性能对比图表（SVG）
├── build_linux.sh              # 多架构 Linux 交叉编译脚本
├── prepare.sh                  # 拉取固定上游依赖并生成 ARM 头文件
├── build_deps.ps1 / build.ps1  # Windows ARMv7 构建脚本
├── check_elf.py                # ELF / ABI / time64 / 符号自动校验
├── install.sh / uninstall.sh   # 多架构安装/卸载模板
└── .github/workflows/          # 自动测试与多架构 Release 发布
```

## 说明与许可

- 开发、性能分析与文档整理使用了 Gemini 与 OpenAI Codex 辅助。
- 仅限个人合法网络与协议研究使用；提 Issue 时请移除密钥、真实地址、证书指纹和本地路径。
- 原创代码采用 [MIT 许可证](LICENSE)，第三方依赖（`picoquic`、`picotls`、`OpenSSL`）保留各自许可。
