#include "h2_common.h"
#include "h2_config.h"
#include "h2_loop.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print_usage(const char *prog) {
    fprintf(stderr,
        "Usage: %s -c <config.yaml> [options]\n"
        "Options:\n"
        "  -c <path>             YAML config file (required)\n"
        "  -cipher <mode>        aes128 (default), chacha20, auto\n"
        "  -cc <algo>            bbr (default) or cubic\n"
        "  -stream-win <bytes>   Initial/target stream recv window (default 524288)\n"
        "  -conn-win <bytes>     Initial/max connection recv window (default 1572864)\n"
        "  -batch <1..32>        recvmmsg/sendmmsg batch size (default 16)\n"
        "  -so-buf <bytes>       Outer QUIC SO_RCVBUF/SO_SNDBUF request (default 2097152)\n"
        "  -sock-buf <bytes>     Alias for -so-buf\n"
        "  -mtu <1200..1492>     IP MTU cap for picoquic PMTUD (default 1464)\n"
        "  -max-udp <N>          Max UDP sessions (default 256)\n"
        "  -max-tcp <N>          Max concurrent TCP connections (default 96)\n"
        "  -max-dgram <512..1420> Max QUIC datagram frame payload (default 1380)\n"
        "  -pkt-train            Enable picoquic packet train pacing mode\n"
        "  -pin-cpu <N>          Pin thread to CPU core N\n"
        "  -stats <sec>          Print compact stats every <sec> seconds (0=off)\n"
        "  -fast-open            Enable TCP fast-open (skip waiting for 0x00 rsp)\n"
        "  -disable-pmtud        Disable QUIC path MTU discovery\n"
        "  -v                    Info logging\n"
        "  -vv                   Debug logging\n"
        "  -h                    Show this help\n",
        prog);
}

static uint32_t parse_u32(const char *s, const char *name) {
    char *end = NULL;
    unsigned long v = strtoul(s, &end, 10);
    if (!end || *end != '\0' || v > 0x7fffffffUL) {
        fprintf(stderr, "invalid value for %s: %s\n", name, s);
        exit(2);
    }
    return (uint32_t)v;
}

int main(int argc, char **argv) {
    h2_config_t cfg;
    h2_config_init(&cfg);
    const char *cfg_path = NULL;

    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i];
        if (strcmp(arg, "-c") == 0 && i + 1 < argc) {
            cfg_path = argv[++i];
        } else if (strcmp(arg, "-cipher") == 0 && i + 1 < argc) {
            const char *m = argv[++i];
            if (strcmp(m, "aes128") == 0 || strcmp(m, "aes") == 0) {
                cfg.cipher = H2_CIPHER_AES128_GCM;
            } else if (strcmp(m, "chacha20") == 0 || strcmp(m, "chacha") == 0) {
                cfg.cipher = H2_CIPHER_CHACHA20;
            } else if (strcmp(m, "auto") == 0) {
                cfg.cipher = H2_CIPHER_AUTO;
            } else {
                fprintf(stderr, "unknown cipher: %s\n", m);
                return 2;
            }
        } else if (strcmp(arg, "-cc") == 0 && i + 1 < argc) {
            const char *cc = argv[++i];
            if (strcmp(cc, "bbr") != 0 && strcmp(cc, "cubic") != 0) {
                fprintf(stderr, "unknown cc algo: %s\n", cc);
                return 2;
            }
            strncpy(cfg.cc_algo, cc, sizeof(cfg.cc_algo) - 1);
        } else if (strcmp(arg, "-stream-win") == 0 && i + 1 < argc) {
            cfg.stream_window = parse_u32(argv[++i], "-stream-win");
        } else if (strcmp(arg, "-conn-win") == 0 && i + 1 < argc) {
            cfg.conn_window = parse_u32(argv[++i], "-conn-win");
        } else if (strcmp(arg, "-batch") == 0 && i + 1 < argc) {
            cfg.batch_size = parse_u32(argv[++i], "-batch");
        } else if ((strcmp(arg, "-so-buf") == 0 || strcmp(arg, "-sock-buf") == 0) && i + 1 < argc) {
            cfg.sock_buf_bytes = parse_u32(argv[++i], arg);
        } else if (strcmp(arg, "-mtu") == 0 && i + 1 < argc) {
            cfg.mtu = parse_u32(argv[++i], "-mtu");
        } else if (strcmp(arg, "-max-udp") == 0 && i + 1 < argc) {
            cfg.max_udp_sessions = parse_u32(argv[++i], "-max-udp");
        } else if (strcmp(arg, "-max-tcp") == 0 && i + 1 < argc) {
            cfg.max_tcp_conns = parse_u32(argv[++i], "-max-tcp");
        } else if (strcmp(arg, "-max-dgram") == 0 && i + 1 < argc) {
            cfg.max_dgram_payload = parse_u32(argv[++i], "-max-dgram");
        } else if (strcmp(arg, "-pkt-train") == 0) {
            cfg.pkt_train = true;
        } else if (strcmp(arg, "-pin-cpu") == 0 && i + 1 < argc) {
            cfg.pin_cpu = atoi(argv[++i]);
        } else if (strcmp(arg, "-stats") == 0 && i + 1 < argc) {
            cfg.stats_interval_sec = atoi(argv[++i]);
        } else if (strcmp(arg, "-fast-open") == 0) {
            cfg.fast_open = true;
        } else if (strcmp(arg, "-disable-pmtud") == 0) {
            cfg.disable_pmtud = true;
        } else if (strcmp(arg, "-v") == 0) {
            cfg.verbose = 1;
        } else if (strcmp(arg, "-vv") == 0) {
            cfg.verbose = 2;
        } else if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        } else if (strcmp(arg, "client") == 0) {
            /* Accept optional 'client' subcommand for drop-in CLI familiarity */
            continue;
        } else {
            fprintf(stderr, "unknown argument: %s\n", arg);
            print_usage(argv[0]);
            return 2;
        }
    }

    if (!cfg_path) {
        print_usage(argv[0]);
        return 2;
    }

    g_h2_verbose = cfg.verbose;
    h2_rand_seed();

    if (h2_config_load_yaml(&cfg, cfg_path) != 0) {
        return 1;
    }
    if (cfg.stream_window < 32768U) cfg.stream_window = 32768U;
    if (cfg.conn_window < cfg.stream_window) cfg.conn_window = cfg.stream_window;

    /* Re-apply CLI verbosity if config doesn't override it */
    g_h2_verbose = cfg.verbose;
    return h2_run(&cfg);
}
