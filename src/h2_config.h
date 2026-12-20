#ifndef H2_CONFIG_H
#define H2_CONFIG_H

#include <stdbool.h>
#include <stdint.h>

#define H2_MAX_FORWARDS 8

typedef struct {
    char listen[128];
    char remote[256];
} h2_forward_rule_t;

typedef enum {
    H2_CIPHER_AES128_GCM = 0,
    H2_CIPHER_CHACHA20   = 1,
    H2_CIPHER_AUTO       = 2
} h2_cipher_pref_t;

typedef struct {
    char server[256];
    char auth[256];

    char tls_sni[256];
    bool tls_insecure;
    bool tls_has_pin;
    uint8_t tls_pin_sha256[32];

    bool has_socks5;
    char socks5_listen[128];

    h2_forward_rule_t udp_forwards[H2_MAX_FORWARDS];
    int udp_forward_count;

    h2_forward_rule_t tcp_forwards[H2_MAX_FORWARDS];
    int tcp_forward_count;

    bool has_tcp_redirect;
    char tcp_redirect_listen[128];

    bool has_udp_tproxy;
    char udp_tproxy_listen[128];
    uint32_t udp_tproxy_timeout_ms;

    /* Performance / tuning options */
    uint32_t stream_window;      /* initial_max_stream_data (default 512 KiB) */
    uint32_t conn_window;        /* initial_max_data (default 1.5 MiB) */
    uint32_t max_idle_ms;        /* default 30000 ms */
    uint32_t keepalive_ms;       /* default 10000 ms */
    uint32_t udp_timeout_ms;     /* forwarding UDP idle timeout (default 60000 ms) */
    uint32_t max_udp_sessions;   /* default 256 */
    uint32_t max_tcp_conns;      /* default 128 */
    uint32_t sock_buf_bytes;     /* SO_RCVBUF/SO_SNDBUF request (default 1 MiB) */
    uint32_t batch_size;         /* recvmmsg/sendmmsg batch (default 16, max 32) */
    uint32_t stream_hi_water;    /* local TCP EPOLLIN pause watermark (default 64 KiB) */
    uint32_t stream_lo_water;    /* local TCP EPOLLIN resume watermark (default 32 KiB) */
    uint32_t max_dgram_payload;  /* max datagram frame size (default 1380) */
    uint32_t mtu;                /* IP MTU cap for picoquic_set_mtu_max (default 1464) */
    h2_cipher_pref_t cipher;     /* default H2_CIPHER_AES128_GCM */
    int pin_cpu;                 /* -1 = no pinning */
    int verbose;                 /* 0 = quiet (errors only), 1 = info, 2 = debug */
    int stats_interval_sec;      /* 0 = disabled */
    bool fast_open;              /* default false */
    char cc_algo[16];            /* "bbr" (default) or "cubic" */
    bool use_gso;                /* default false */
    bool disable_pmtud;          /* default false */
    bool pkt_train;              /* default false */
    uint32_t max_udp_tproxy_socks; /* cached transparent reply sockets (default 64) */
} h2_config_t;

void h2_config_init(h2_config_t *cfg);
int h2_config_load_yaml(h2_config_t *cfg, const char *path);
int h2_config_validate(const h2_config_t *cfg);

#endif
