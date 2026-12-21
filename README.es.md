# hysteria2-lite

[![Protocol tests](https://github.com/shapelq/hysteria2-lite/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/shapelq/hysteria2-lite/actions/workflows/tests.yml) [![MIT](https://img.shields.io/badge/license-MIT-167D65)](LICENSE)

[English](README.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [Español](README.es.md)

Cliente Hysteria 2 escrito en C para routers Linux con poca memoria (`armv7`, `aarch64`, `x86_64`, `mipsel`). Multiplexa conexiones con epoll y picoquic en un solo hilo. Admite SOCKS5 TCP, reenvío fijo TCP/UDP, TCP REDIRECT y UDP TPROXY. El sistema anfitrión gestiona las rutas, el DNS, el cortafuegos y los procesos.

## [Instalar o eliminar v2.2.0](https://github.com/shapelq/hysteria2-lite/releases/tag/v2.2.0)

Se publican compilaciones automáticas para `armv7` (dinámica con `libcrypto.so.1.1`), y compilaciones totalmente estáticas (musl + OpenSSL 3.5.10) para `aarch64`, `x86_64` y `mipsel` (MIPS32r2 little-endian soft-float para routers MT7621 como K2P, CR660x, RM2100 y Newifi D2). Ejecuta como root con curl y BusyBox; el script detecta la arquitectura, verifica SHA-256 y `-h`, e instala solo `/usr/bin/h2-lite`.

```sh
# Instalar
(f=$(mktemp) || exit 1; trap 'rm -f "$f"' EXIT; curl -fsSL --proto '=https' --proto-redir '=https' -o "$f" https://github.com/shapelq/hysteria2-lite/releases/download/v2.2.0/install.sh && sh "$f")

# Desinstalar
(f=$(mktemp) || exit 1; trap 'rm -f "$f"' EXIT; curl -fsSL --proto '=https' --proto-redir '=https' -o "$f" https://github.com/shapelq/hysteria2-lite/releases/download/v2.2.0/uninstall.sh && sh "$f")
```

## Mediciones locales

![Mediciones locales](docs/benchmarks.svg)

En un router ARMv7 de dos núcleos con 167 MiB de RAM gestionada y sin swap, la memoria residente pasó de **12,1–15,4 MiB** a **1,91–2,96 MiB**. Una descarga de 10 MB pasó de unos 2,1–2,6 MB/s a 3,83 MB/s. La solicitud de Google 204 tardó 0,537 s frente a 1,764 s.

El 19 de diciembre de 2026 se comparó el cliente anterior en Go con la v2 tras ajustar UDP. Se midió la memoria en el router y se usó el mismo PC Windows para las solicitudes. Variaron la hora y la carga de red. Una muestra posterior de la v2.1 registró 3,07 MiB de RSS y 17 MiB disponibles. Falta repetir las mediciones con el binario recompilado.

## Compilación cruzada en Windows

Instala Git para Windows con Bash y Perl, PowerShell 7, Zig 0.15.2 y uv. Añade `zig` y `uv` al PATH. Ejecuta ambos comandos desde la raíz del proyecto. [prepare.sh](prepare.sh) descarga revisiones fijas de picoquic, picotls y OpenSSL y genera las cabeceras para ARM.

**Git Bash**

```bash
bash prepare.sh
```

**PowerShell 7**

```powershell
./build.ps1 -RebuildDeps
```

Copia solo `out/h2-lite`. **Nunca instales la biblioteca provisional de `out/link-stub`.** En Linux puedes compilar cualquier arquitectura con `bash build_linux.sh <armv7|aarch64|x86_64|mipsel>`. [release.yml](.github/workflows/release.yml) publica automáticamente las versiones con etiquetas `v*`.

## Pruebas de protocolo

[GitHub Actions](.github/workflows/tests.yml) ejecuta las [pruebas](tests/test_proto.c) en Linux con cada push y pull request. Cubren enteros de longitud variable, tramas TCP, reensamblado UDP, respuestas de autenticación HTTP/3 y decodificación Huffman. Para ejecutarlas sin conexión en Windows:

```powershell
zig cc -std=gnu11 -Wall -Wextra -Isrc tests/test_proto.c src/h2_proto.c src/h2_http3.c -o test.exe
./test.exe
```

## Configuración

Copia el [ejemplo](examples/config.example.yaml) a un archivo privado fuera del repositorio. Sustituye el servidor, el secreto, el SNI y la huella SHA-256 del certificado final en DER, obtenida por un canal fiable. El [analizador](src/h2_config.c) admite un subconjunto de YAML y puede ignorar claves desconocidas. En el dispositivo:

```sh
chmod 600 config.yaml
./h2-lite -c ./config.yaml
```

El ejemplo limita SOCKS5 TCP sin autenticación a la interfaz local. No lo expongas a redes externas. El reenvío transparente requiere configurar el núcleo y el cortafuegos y excluir la conexión al servidor. Consulta `./h2-lite -h`. Elimina credenciales, direcciones, huellas y rutas locales de los informes.

## Uso de IA y licencia

Gemini y OpenAI Codex ayudaron con el desarrollo, el análisis de rendimiento y la documentación. La gráfica refleja mediciones locales. El código original usa la [licencia MIT](LICENSE). Cada dependencia conserva su licencia.
