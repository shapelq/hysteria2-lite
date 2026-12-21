# hysteria2-lite

[![Protocol tests](https://github.com/shapelq/hysteria2-lite/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/shapelq/hysteria2-lite/actions/workflows/tests.yml) [![MIT](https://img.shields.io/badge/license-MIT-167D65)](LICENSE)

[English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [Español](README.es.md)

面向低内存 Linux 路由器（`armv7`、`aarch64`、`x86_64`、`mipsel`）的 Hysteria 2 客户端。使用 C、单线程 epoll 和 picoquic 实现连接复用，支持 SOCKS5 TCP、固定 TCP/UDP 转发、TCP REDIRECT 及 UDP TPROXY。

这是独立的客户端源码。拨号、防火墙、策略路由、DNS 分流和进程管理由使用者的系统负责。构建脚本不会连接路由器或写入系统配置。

## [一键安装与卸载 v2.2.0](https://github.com/shapelq/hysteria2-lite/releases/tag/v2.2.0)

自动构建并发布以下四种架构：

- **ARMv7 (`armv7l`)**：精简动态链接版（`/lib/ld-musl-armhf.so.1` + `libcrypto.so.1.1`），延续 v2.1.0，兼容 OpenWrt 21.02/22.03/Nwrt。
- **ARM64 (`aarch64`)**：完全静态链接（musl + OpenSSL 3.5.10），不依赖系统 OpenSSL 版本。
- **x86_64 (`amd64`)**：完全静态链接（musl + OpenSSL 3.5.10），适用于软路由 / 虚拟机 / 服务器。
- **MIPS32r2 小端软浮点 (`mipsel`)**：完全静态链接（musl + OpenSSL 3.5.10），适用于 MT7621 路由（如 K2P、CR660x、RM2100、Newifi D2 等）。

以 root 身份且系统备有 curl 与 BusyBox 时按需执行其中一条。脚本会自动识别架构、校验 SHA-256 并试运行 `-h`，仅安装 `/usr/bin/h2-lite`。配置、服务和路由需自行设置。卸载前请先停止客户端，脚本只移除摘要匹配的程序，保留配置。

```sh
# 安装
(f=$(mktemp) || exit 1; trap 'rm -f "$f"' EXIT; curl -fsSL --proto '=https' --proto-redir '=https' -o "$f" https://github.com/shapelq/hysteria2-lite/releases/download/v2.2.0/install.sh && sh "$f")

# 卸载
(f=$(mktemp) || exit 1; trap 'rm -f "$f"' EXIT; curl -fsSL --proto '=https' --proto-redir '=https' -o "$f" https://github.com/shapelq/hysteria2-lite/releases/download/v2.2.0/uninstall.sh && sh "$f")
```

## 本地实测

![旧 Go 客户端与 h2-lite v2 加 UDP 调优的内存、吞吐和响应时间对比](docs/benchmarks.svg)

在双核 ARMv7、约 167 MiB 可用物理内存、无 swap 的路由器上，客户端常驻内存从 **12.1–15.4 MiB** 降至 **1.91–2.96 MiB**。单次 10 MB 下载从约 2.1–2.6 MB/s 提升到 3.83 MB/s。Google 204 请求耗时从 1.764 秒降至 0.537 秒，缩短约 70%。

图表来自 2026 年 12 月 19 日的本地记录。内存在路由器上采样，网络请求由同一台 Windows 终端发起。浅色部分表示观测区间，各行独立缩放。新版同时调整了 UDP 参数，测试时段和链路负载也有差异，无法将改善全部归因于客户端代码。后续 v2.1 单次记录为进程 RSS 3.07 MiB、系统可用内存 17.0 MiB。本仓库重新构建的产物尚未复现实机数据。

## 构建

目标为 ARMv7 Cortex-A7、musl 1.1.x 硬浮点 ABI、动态链接 libcrypto.so.1.1。构建机使用 Windows、Git for Windows（含 Bash 和 Perl）、PowerShell 7、Zig 0.15.2 与 uv。请把 zig 和 uv 加入 PATH。首次运行需要联网。

先在仓库根目录的 **Git Bash** 中执行：

```bash
bash prepare.sh
```

脚本拉取固定提交，生成 ARM 版 OpenSSL 头文件。随后在同一目录的 **PowerShell** 中执行：

```powershell
./build.ps1 -RebuildDeps
```

输出为 `out/h2-lite`。脚本会交叉链接测试程序并检查 ELF、动态依赖、RPATH 和 time64 符号。交叉链接不代表已在目标硬件运行。仅复制客户端，**禁止部署 out/link-stub 中的占位库**。

在装有 Zig 0.15.2、Perl、Make 与 Python 3 的 Linux 环境中，可直接交叉编译任意目标架构：

```bash
bash build_linux.sh armv7    # 动态链接 libcrypto.so.1.1（Cortex-A7）
bash build_linux.sh aarch64  # 静态链接 musl + OpenSSL 3.5.10
bash build_linux.sh x86_64   # 静态链接 musl + OpenSSL 3.5.10
bash build_linux.sh mipsel   # 静态链接 musl + OpenSSL 3.5.10（mips32r2 软浮点）
```

推送 `v*` 标签后由 [release.yml](.github/workflows/release.yml) 自动构建并发布。

## 本地测试

无需下载网络库或连接服务器。使用 PowerShell 和 Zig：

```powershell
zig cc -std=gnu11 -Wall -Wextra -Isrc tests/test_proto.c src/h2_proto.c src/h2_http3.c -o test.exe
./test.exe
```

[测试](tests/test_proto.c)覆盖可变长度整数、TCP 帧、UDP 分片重组、HTTP/3 认证响应及 Huffman 解码。[GitHub Actions](.github/workflows/tests.yml) 在推送和拉取请求时自动运行 Linux 协议测试。

## 配置和运行

将 [示例](examples/config.example.yaml) 复制为仓库外的私有文件，填写服务器、认证信息、SNI 和经可信渠道获得的服务器叶证书 DER 的 SHA-256 指纹。示例使用保留域名，认证留空，指纹占位符会被拒绝。配置解析器仅支持 [源码](src/h2_config.c) 中的 YAML 子集，未知键可能被忽略。

在兼容的目标系统上执行：

```sh
chmod 600 config.yaml
./h2-lite -c ./config.yaml
```

示例仅在回环地址开放无认证 SOCKS5 TCP。请勿将其暴露给不受信任的网络。透明转发需要另行配置内核和防火墙，并确保服务器连接不会再次被重定向。使用 `./h2-lite -h` 查看参数。

## 兼容范围与依赖

- [picoquic](https://github.com/private-octopus/picoquic)、[picotls](https://github.com/h2o/picotls)、[OpenSSL](https://github.com/openssl/openssl) 的版本固定在 [prepare.sh](prepare.sh)，源码和许可证从各自上游获取。
- `armv7` 动态构建使用 OpenSSL 1.1.1q 头文件和特定符号清单；`aarch64`、`x86_64`、`mipsel` 静态构建内置最小化 OpenSSL 3.5.10 `libcrypto.a`，可同时运行在 OpenWrt 21.02–24.10+ 及常见 Linux 发行版上。
- [兼容层](build_shims/musl11_time64_compat.c) 仅用于 `armv7` 动态链接旧 musl。修改依赖或目标 ABI 后请重新构建并在目标设备验证证书、连接和转发。
- 提交问题时请移除令牌、真实地址、证书指纹及本机路径，避免上传配置文件和原始日志。

## AI 辅助与许可

开发、性能排查和文档整理过程中使用了 Gemini 和 OpenAI Codex 辅助。图表依据本地测量记录绘制。

本项目原创部分采用 [MIT 许可证](LICENSE)。第三方依赖遵循各自的许可证。
