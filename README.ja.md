# hysteria2-lite

[![Protocol tests](https://github.com/shapelq/hysteria2-lite/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/shapelq/hysteria2-lite/actions/workflows/tests.yml) [![MIT](https://img.shields.io/badge/license-MIT-167D65)](LICENSE)

[English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [Español](README.es.md)

メモリの少ない ARMv7 Linux ルーター向けに C で実装した Hysteria 2 クライアントです。単一スレッドの epoll と picoquic で接続を多重化します。SOCKS5 TCP、固定 TCP/UDP 転送、TCP REDIRECT、UDP TPROXY に対応します。経路制御、DNS、ファイアウォール、プロセス管理はホスト側で設定します。

## [v2.1.0 のインストールと削除](https://github.com/shapelq/hysteria2-lite/releases/tag/v2.1.0)

musl ハードフロート、libcrypto.so.1.1、curl、BusyBox を備えた ARMv7 Linux で、必要なコマンドを root で実行します。SHA-256 と `-h` の動作を確認し、`/usr/bin/h2-lite` だけを設置します。サービスと経路は手動設定です。削除前に停止してください。設定は残り、ハッシュが一致する実行ファイルだけを削除します。

```sh
# インストール
(f=$(mktemp) || exit 1; trap 'rm -f "$f"' EXIT; curl -fsSL --proto '=https' --proto-redir '=https' -o "$f" https://github.com/shapelq/hysteria2-lite/releases/download/v2.1.0/install.sh && sh "$f")

# 削除
(f=$(mktemp) || exit 1; trap 'rm -f "$f"' EXIT; curl -fsSL --proto '=https' --proto-redir '=https' -o "$f" https://github.com/shapelq/hysteria2-lite/releases/download/v2.1.0/uninstall.sh && sh "$f")
```

## 実機での測定結果

![実機での測定結果](docs/benchmarks.svg)

デュアルコア ARMv7、管理対象メモリ 167 MiB、スワップなしの環境で、RSS は **12.1–15.4 MiB** から **1.91–2.96 MiB** に減少しました。10 MB のダウンロード速度は約 2.1–2.6 MB/s から 3.83 MB/s に上がり、Google 204 の応答時間は 1.764 秒から 0.537 秒に短縮されました。

2026 年 12 月 19 日に旧 Go 版と UDP 調整後の v2 を比較しました。メモリはルーター上で測定し、通信には同じ Windows PC を使いました。時間帯と負荷は異なります。後日の v2.1 の測定値は RSS 3.07 MiB、利用可能メモリ 17 MiB です。再ビルドしたバイナリの実機性能は未検証です。

## Windows でのクロスビルド

Git for Windows（Bash、Perl を含む）、PowerShell 7、Zig 0.15.2、uv を用意し、`zig` と `uv` に PATH を通します。リポジトリのルートで順に実行します。[prepare.sh](prepare.sh) は picoquic、picotls、OpenSSL の指定コミットを取得し、ARM 用ヘッダーを生成します。

**Git Bash**

```bash
bash prepare.sh
```

**PowerShell 7**

```powershell
./build.ps1 -RebuildDeps
```

転送するのは `out/h2-lite` のみです。**`out/link-stub` の仮ライブラリは配備禁止です。** 対象は Cortex-A7、musl 1.1.x のハードフロート ABI、`libcrypto.so.1.1` です。旧版 OpenSSL 1.1.1q のヘッダーを使用します。ELF 検査後も実機で動作をご確認ください。OpenSSL 3 と他の CPU は未検証です。

## プロトコルテスト

[GitHub Actions](.github/workflows/tests.yml) はプッシュとプルリクエスト時に Linux で[テスト](tests/test_proto.c)を実行します。可変長整数、TCP フレーム、UDP 再構成、HTTP/3 認証応答、ハフマン復号を検証します。Windows でもオフラインで実行できます。

```powershell
zig cc -std=gnu11 -Wall -Wextra -Isrc tests/test_proto.c src/h2_proto.c src/h2_http3.c -o test.exe
./test.exe
```

## 設定と起動

[設定例](examples/config.example.yaml)をリポジトリ外にコピーし、サーバー、認証情報、SNI、信頼できる経路で入手したリーフ証明書（DER）の SHA-256 指紋を設定します。[パーサー](src/h2_config.c)は YAML の一部にのみ対応し、未知のキーを無視する場合があります。対象機器で実行します。

```sh
chmod 600 config.yaml
./h2-lite -c ./config.yaml
```

認証なしの SOCKS5 TCP はループバック限定で使用してください。透過転送にはカーネルとファイアウォールの設定が必要です。サーバー自身への接続は転送対象から除外してください。詳細は `./h2-lite -h` を参照してください。報告時は秘密情報、アドレス、指紋、ローカルパスを削除してください。

## AI の利用とライセンス

開発、性能分析、文書作成に Gemini と OpenAI Codex を利用しました。グラフは実測値に基づきます。独自部分は [MIT](LICENSE)、依存ライブラリにはそれぞれのライセンスが適用されます。
