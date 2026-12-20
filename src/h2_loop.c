#include "h2_loop.h"
#include "h2_common.h"
#include "h2_http3.h"
#include "h2_proto.h"

#include "picoquic.h"
#include "picoquic_bbr.h"
#include "picoquic_cubic.h"
#include "picotls.h"
#include "picotls/openssl.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <openssl/x509.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

#ifndef SOL_IP
#define SOL_IP IPPROTO_IP
#endif
#ifndef IP_TRANSPARENT
#define IP_TRANSPARENT 19
#endif
#ifndef IP_RECVORIGDSTADDR
#define IP_RECVORIGDSTADDR 20
#endif
#ifndef IP_ORIGDSTADDR
#define IP_ORIGDSTADDR 20
#endif
#ifndef SO_ORIGINAL_DST
#define SO_ORIGINAL_DST 80
#endif

#define H2_MAX_EVENTS        64
#define H2_MAX_BATCH         32
#define H2_PKT_BUF_SIZE      1536
#define H2_UP_BUF_SIZE       4096
#define H2_DGRAM_QUEUE_CAP   256
#define H2_DGRAM_BUF_SIZE    1420
#define H2_TPROXY_BATCH      16
#define H2_INNER_UDP_BUF     524288U
#define H2_AUTH_TIMEOUT_MS   10000U
#define H2_TCP_IDLE_MS       600000U /* 10 min idle TCP reaper */
#define H2_TPROXY_SOCK_IDLE  120000U /* 2 min idle reply socket reaper */
#define H2_BACKOFF_INIT_MS   200U
#define H2_BACKOFF_MAX_MS    5000U
#define H2_MAX_EPOLL_RX_LOOP 2

static volatile sig_atomic_t g_stop = 0;

static void on_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

typedef enum {
    TAG_QUIC = 1,
    TAG_SOCKS5_LISTEN,
    TAG_TCP_REDIR_LISTEN,
    TAG_TCP_FWD_LISTEN,
    TAG_UDP_FWD_LISTEN,
    TAG_UDP_TPROXY_LISTEN,
    TAG_TCP_CONN
} h2_tag_kind_t;

typedef struct {
    h2_tag_kind_t kind;
    int idx;
} h2_epoll_tag_t;

typedef enum {
    CONN_DISCONNECTED = 0,
    CONN_CONNECTING,
    CONN_AUTH_SENT,
    CONN_READY
} h2_conn_state_t;

typedef enum {
    TCP_ST_SOCKS_GREET = 0,
    TCP_ST_SOCKS_REQ,
    TCP_ST_WAIT_H2_RSP,
    TCP_ST_RELAY
} h2_tcp_state_t;

typedef struct h2_app h2_app_t;

typedef struct h2_tcp_conn {
    h2_epoll_tag_t tag; /* MUST be first for epoll ptr */
    h2_app_t *app;
    struct h2_tcp_conn *prev;
    struct h2_tcp_conn *next;
    struct h2_tcp_conn *dead_next;

    int fd;
    uint32_t ep_events;
    bool dead;
    bool is_socks5;
    bool stream_open;
    bool tcp_rsp_done;
    bool local_eof;
    bool quic_fin_sent;
    bool quic_fin_recvd;
    bool shutdown_wr_done;
    bool app_fc_enabled;

    h2_tcp_state_t state;
    picoquic_cnx_t *cnx;
    uint64_t stream_id;

    uint64_t rx_consumed;
    uint64_t rx_last_opened;
    uint64_t last_active_ms;

    char target_addr[280];

    /* SOCKS5 handshake mini-buffer */
    uint8_t hs_buf[270];
    size_t hs_len;

    h2_tcprsp_parser_t rsp_parser;

    /* Local TCP -> QUIC buffer (lazily allocated at 4 KiB) */
    uint8_t *up_buf;
    size_t up_off;
    size_t up_len;

    /* QUIC -> Local TCP overflow buffer (allocated ONLY on EAGAIN!) */
    uint8_t *down_buf;
    size_t down_off;
    size_t down_len;
    size_t down_cap;
} h2_tcp_conn_t;

typedef struct {
    h2_epoll_tag_t tag;
    int fd;
    int rule_idx;
} h2_fwd_listener_t;

typedef struct {
    bool in_use;
    bool is_tproxy;
    int fwd_idx;
    uint32_t session_id;
    struct sockaddr_storage client_addr;
    socklen_t client_len;
    struct sockaddr_storage orig_dst;
    socklen_t orig_dst_len;
    uint64_t last_used_ms;
} h2_udp_session_t;

typedef struct {
    int fd;
    struct sockaddr_storage bound_addr;
    socklen_t bound_len;
    uint64_t last_used_ms;
} h2_tproxy_sock_t;

typedef struct {
    uint16_t len;
    uint8_t retries;
    uint8_t data[H2_DGRAM_BUF_SIZE];
} h2_dgram_item_t;

typedef struct {
    ptls_openssl_override_verify_certificate_t super;
    const h2_config_t *cfg;
} h2_pin_override_t;

struct h2_app {
    const h2_config_t *cfg;
    int epoll_fd;
    int quic_fd;
    h2_epoll_tag_t quic_tag;

    struct sockaddr_storage server_addr;
    socklen_t server_addr_len;
    struct sockaddr_storage local_udp_addr;
    char server_sni[256];

    picoquic_quic_t *quic;
    picoquic_cnx_t *cnx;
    ptls_openssl_verify_certificate_t verifier;
    h2_pin_override_t pin_override;
    bool verifier_inited;

    h2_conn_state_t state;
    bool udp_enabled;
    uint64_t h3_ctrl_sid;
    uint64_t h3_auth_sid;
    h2_h3_auth_parser_t auth_parser;

    uint64_t connect_start_ms;
    uint64_t next_reconnect_ms;
    uint32_t backoff_ms;
    uint64_t last_sweep_ms;
    uint64_t last_stats_ms;

    h2_epoll_tag_t socks5_tag;
    int socks5_fd;
    h2_epoll_tag_t tcp_redir_tag;
    int tcp_redir_fd;
    h2_fwd_listener_t tcp_fwd[H2_MAX_FORWARDS];
    h2_fwd_listener_t udp_fwd[H2_MAX_FORWARDS];
    h2_epoll_tag_t udp_tproxy_tag;
    int udp_tproxy_fd;

    h2_tcp_conn_t *tcp_head;
    h2_tcp_conn_t *dead_head;
    uint32_t tcp_count;

    h2_udp_session_t *udp_sessions;
    uint32_t next_udp_sid;
    uint16_t next_pkt_id;
    h2_defragger_t defrag;

    h2_tproxy_sock_t *tproxy_socks;

    h2_dgram_item_t *dgram_q;
    uint32_t dq_head;
    uint32_t dq_tail;
    uint32_t dq_count;

    /* Batch I/O buffers */
    uint8_t *rx_bufs;
    uint8_t *tx_bufs;
    struct mmsghdr rx_msgs[H2_MAX_BATCH];
    struct mmsghdr tx_msgs[H2_MAX_BATCH];
    struct iovec rx_iovs[H2_MAX_BATCH];
    struct iovec tx_iovs[H2_MAX_BATCH];
    struct sockaddr_storage rx_addrs[H2_MAX_BATCH];
    struct sockaddr_storage tx_addrs[H2_MAX_BATCH];

    /* Batch I/O buffers for udpTProxy (allocated only if enabled) */
    uint8_t *tproxy_rx_bufs;
    uint8_t *tproxy_cbufs;
    struct mmsghdr tproxy_msgs[H2_TPROXY_BATCH];
    struct iovec tproxy_iovs[H2_TPROXY_BATCH];
    struct sockaddr_storage tproxy_addrs[H2_TPROXY_BATCH];

    /* Stats */
    uint64_t stat_rx_pkts;
    uint64_t stat_tx_pkts;
    uint64_t stat_rx_bytes;
    uint64_t stat_tx_bytes;
    uint64_t stat_tcp_opened;
    uint64_t stat_udp_tx;
    uint64_t stat_udp_rx;
    uint64_t stat_udp_drops;
    uint64_t stat_reconnects;
    uint64_t stat_auth_ms;
};

/* --- Epoll helpers --- */

static int ep_add(h2_app_t *app, int fd, uint32_t events, h2_epoll_tag_t *tag) {
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = events;
    ev.data.ptr = tag;
    return epoll_ctl(app->epoll_fd, EPOLL_CTL_ADD, fd, &ev);
}

static void ep_mod_conn(h2_tcp_conn_t *c, uint32_t events) {
    if (c->dead || c->fd < 0 || c->ep_events == events) return;
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = events;
    ev.data.ptr = &c->tag;
    if (epoll_ctl(c->app->epoll_fd, EPOLL_CTL_MOD, c->fd, &ev) == 0) {
        c->ep_events = events;
    }
}

static void tcp_update_epoll(h2_tcp_conn_t *c) {
    if (c->dead || c->fd < 0) return;
    uint32_t ev = EPOLLRDHUP;
    if (c->state == TCP_ST_SOCKS_GREET || c->state == TCP_ST_SOCKS_REQ) {
        ev |= EPOLLIN;
    } else if (c->state == TCP_ST_RELAY && !c->local_eof && c->up_len == 0) {
        ev |= EPOLLIN;
    }
    if (c->down_len > 0) {
        ev |= EPOLLOUT;
    }
    ep_mod_conn(c, ev);
}

/* --- Certificate pinning override callback --- */

static int pin_override_cb(ptls_openssl_override_verify_certificate_t *self,
                           ptls_t *tls, int ret, int ossl_ret, X509 *cert,
                           STACK_OF(X509) *chain) {
    (void)tls;
    (void)ossl_ret;
    (void)chain;
    h2_pin_override_t *po = (h2_pin_override_t *)self;
    const h2_config_t *cfg = po->cfg;

    if (cfg->tls_has_pin) {
        if (!cert) {
            H2_LOG_ERR("TLS pin check: server sent no certificate");
            return PTLS_ALERT_CERTIFICATE_REQUIRED;
        }
        unsigned char *der = NULL;
        int der_len = i2d_X509(cert, &der);
        if (der_len <= 0 || !der) {
            H2_LOG_ERR("TLS pin check: i2d_X509 failed");
            return PTLS_ALERT_BAD_CERTIFICATE;
        }
        unsigned char digest[32];
        SHA256(der, (size_t)der_len, digest);
        OPENSSL_free(der);
        if (CRYPTO_memcmp(digest, cfg->tls_pin_sha256, 32) != 0) {
            H2_LOG_ERR("TLS pinSHA256 mismatch (got %02x%02x%02x%02x..., expected %02x%02x%02x%02x...)",
                       digest[0], digest[1], digest[2], digest[3],
                       cfg->tls_pin_sha256[0], cfg->tls_pin_sha256[1],
                       cfg->tls_pin_sha256[2], cfg->tls_pin_sha256[3]);
            return PTLS_ALERT_BAD_CERTIFICATE;
        }
        H2_LOG_DBG("TLS pinSHA256 matched");
        return 0;
    }

    if (cfg->tls_insecure) {
        return 0;
    }
    return ret;
}

/* --- TCP connection lifecycle --- */

static void tcp_conn_mark_dead(h2_tcp_conn_t *c, bool abort_stream) {
    if (c->dead) return;
    h2_app_t *app = c->app;
    c->dead = true;

    if (c->fd >= 0) {
        epoll_ctl(app->epoll_fd, EPOLL_CTL_DEL, c->fd, NULL);
        close(c->fd);
        c->fd = -1;
    }
    if (c->stream_open && c->cnx && c->cnx == app->cnx) {
        picoquic_reset_stream_ctx(c->cnx, c->stream_id);
        if (abort_stream) {
            (void)picoquic_discard_stream(c->cnx, c->stream_id, 0);
        }
    }
    c->stream_open = false;
    c->cnx = NULL;

    /* Unlink from active list */
    if (c->prev) c->prev->next = c->next;
    else app->tcp_head = c->next;
    if (c->next) c->next->prev = c->prev;
    c->prev = c->next = NULL;
    if (app->tcp_count > 0) app->tcp_count--;

    /* Queue for safe post-batch free */
    c->dead_next = app->dead_head;
    app->dead_head = c;
}

static void tcp_conn_reap_dead(h2_app_t *app) {
    h2_tcp_conn_t *c = app->dead_head;
    app->dead_head = NULL;
    while (c) {
        h2_tcp_conn_t *nxt = c->dead_next;
        free(c->up_buf);
        free(c->down_buf);
        free(c);
        c = nxt;
    }
}

static void tcp_close_all_for_cnx(h2_app_t *app, picoquic_cnx_t *cnx) {
    h2_tcp_conn_t *c = app->tcp_head;
    while (c) {
        h2_tcp_conn_t *nxt = c->next;
        if (!cnx || c->cnx == cnx) {
            tcp_conn_mark_dead(c, false);
        }
        c = nxt;
    }
}

static int tcp_buffer_down(h2_tcp_conn_t *c, const uint8_t *data, size_t len) {
    if (len == 0) return 0;
    size_t max_cap = c->app->cfg->stream_window;
    if (c->down_len + len > max_cap) {
        H2_LOG_ERR("tcp down buffer overflow (%zu + %zu > %zu)", c->down_len, len, max_cap);
        return -1;
    }
    if (!c->down_buf || c->down_off + c->down_len + len > c->down_cap) {
        if (c->down_buf && c->down_off > 0 && c->down_len + len <= c->down_cap) {
            memmove(c->down_buf, c->down_buf + c->down_off, c->down_len);
            c->down_off = 0;
        } else {
            size_t new_cap = c->down_cap ? c->down_cap : 8192U;
            while (new_cap < c->down_len + len) {
                new_cap *= 2U;
            }
            if (new_cap > max_cap) new_cap = max_cap;
            uint8_t *nb = (uint8_t *)malloc(new_cap);
            if (!nb) return -1;
            if (c->down_len > 0 && c->down_buf) {
                memcpy(nb, c->down_buf + c->down_off, c->down_len);
            }
            free(c->down_buf);
            c->down_buf = nb;
            c->down_off = 0;
            c->down_cap = new_cap;
        }
    }
    memcpy(c->down_buf + c->down_off + c->down_len, data, len);
    c->down_len += len;
    return 0;
}

static int tcp_write_down(h2_tcp_conn_t *c, const uint8_t *data, size_t len) {
    if (c->dead || c->fd < 0 || len == 0) return 0;
    if (c->down_len > 0) {
        if (tcp_buffer_down(c, data, len) != 0) return -1;
        tcp_update_epoll(c);
        return 0;
    }
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(c->fd, data + sent, len - sent, MSG_NOSIGNAL);
        if (n > 0) {
            sent += (size_t)n;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (tcp_buffer_down(c, data + sent, len - sent) != 0) return -1;
            tcp_update_epoll(c);
            return 0;
        } else {
            return -1;
        }
    }
    return 0;
}

static void tcp_maybe_open_fc(h2_tcp_conn_t *c) {
    if (c->dead || !c->stream_open || !c->cnx || !c->app_fc_enabled || c->down_len > 0) {
        return;
    }
    uint32_t win = c->app->cfg->stream_window;
    if (c->rx_consumed >= c->rx_last_opened + (win / 2U)) {
        (void)picoquic_open_flow_control(c->cnx, c->stream_id, win);
        c->rx_last_opened = c->rx_consumed;
    }
}

static void tcp_check_done(h2_tcp_conn_t *c) {
    if (c->dead) return;
    if (c->quic_fin_recvd && c->down_len == 0 && !c->shutdown_wr_done && c->fd >= 0) {
        shutdown(c->fd, SHUT_WR);
        c->shutdown_wr_done = true;
    }
    if (c->quic_fin_recvd && c->down_len == 0 && c->local_eof &&
        (c->quic_fin_sent || !c->stream_open)) {
        tcp_conn_mark_dead(c, false);
    }
}

static int tcp_send_socks5_reply(h2_tcp_conn_t *c, uint8_t rep) {
    const uint8_t reply[10] = {0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0};
    return tcp_write_down(c, reply, sizeof(reply));
}

static int tcp_open_h2_stream(h2_tcp_conn_t *c) {
    h2_app_t *app = c->app;
    if (app->state != CONN_READY || !app->cnx) {
        if (c->is_socks5) (void)tcp_send_socks5_reply(c, 0x01);
        return -1;
    }
    uint8_t req[2560];
    int req_len = h2_encode_tcp_request(c->target_addr, req, sizeof(req));
    if (req_len <= 0) {
        if (c->is_socks5) (void)tcp_send_socks5_reply(c, 0x04);
        return -1;
    }

    uint64_t sid = picoquic_get_next_local_stream_id(app->cnx, 0);
    int rc = picoquic_add_to_stream_with_ctx(app->cnx, sid, req, (size_t)req_len, 0, c);
    if (rc != 0) {
        H2_LOG_ERR("open stream for %s failed: %d", c->target_addr, rc);
        if (c->is_socks5) (void)tcp_send_socks5_reply(c, 0x01);
        return -1;
    }
    c->cnx = app->cnx;
    c->stream_id = sid;
    c->stream_open = true;
    c->tcp_rsp_done = false;
    c->app_fc_enabled = false;
    if (picoquic_set_app_flow_control(app->cnx, sid, 1) == 0) {
        c->app_fc_enabled = true;
    }
    h2_tcprsp_init(&c->rsp_parser);
    c->state = TCP_ST_WAIT_H2_RSP;
    app->stat_tcp_opened++;

    if (app->cfg->fast_open) {
        if (c->is_socks5) {
            if (tcp_send_socks5_reply(c, 0x00) != 0) return -1;
        }
        c->state = TCP_ST_RELAY;
    }
    tcp_update_epoll(c);
    H2_LOG_DBG("tcp open sid=%llu -> %s", (unsigned long long)sid, c->target_addr);
    return 0;
}

static void tcp_handle_stream_data(h2_tcp_conn_t *c, const uint8_t *bytes, size_t len, bool is_fin) {
    if (c->dead) return;
    c->last_active_ms = h2_now_ms();
    c->rx_consumed += len;

    size_t off = 0;
    if (!c->tcp_rsp_done && len > 0) {
        size_t consumed = 0;
        int rc = h2_tcprsp_feed(&c->rsp_parser, bytes, len, &consumed);
        off = consumed;
        if (rc < 0) {
            H2_LOG_ERR("tcp rsp parse error sid=%llu (%s)",
                       (unsigned long long)c->stream_id, c->target_addr);
            if (c->is_socks5 && !c->app->cfg->fast_open) {
                (void)tcp_send_socks5_reply(c, 0x01);
            }
            tcp_conn_mark_dead(c, true);
            return;
        }
        if (rc == 1) {
            c->tcp_rsp_done = true;
            if (c->rsp_parser.status != 0) {
                H2_LOG_DBG("tcp remote error sid=%llu %s: %s",
                           (unsigned long long)c->stream_id, c->target_addr, c->rsp_parser.msg);
                if (c->is_socks5 && !c->app->cfg->fast_open) {
                    (void)tcp_send_socks5_reply(c, 0x05);
                }
                tcp_conn_mark_dead(c, true);
                return;
            }
            if (!c->app->cfg->fast_open) {
                if (c->is_socks5 && tcp_send_socks5_reply(c, 0x00) != 0) {
                    tcp_conn_mark_dead(c, true);
                    return;
                }
                c->state = TCP_ST_RELAY;
                tcp_update_epoll(c);
            }
        }
    }

    if (off < len) {
        if (tcp_write_down(c, bytes + off, len - off) != 0) {
            tcp_conn_mark_dead(c, true);
            return;
        }
    }

    if (is_fin) {
        c->quic_fin_recvd = true;
        tcp_check_done(c);
    } else {
        tcp_maybe_open_fc(c);
    }
}

static int tcp_handle_prepare_to_send(h2_tcp_conn_t *c, void *ctx, size_t max_len) {
    if (c->dead) {
        (void)picoquic_provide_stream_data_buffer(ctx, 0, 0, 0);
        return 0;
    }
    if (c->up_len == 0) {
        if (c->local_eof && !c->quic_fin_sent) {
            uint8_t *dst = picoquic_provide_stream_data_buffer(ctx, 0, 1, 0);
            if (!dst) return -1;
            c->quic_fin_sent = true;
            tcp_check_done(c);
            return 0;
        }
        (void)picoquic_provide_stream_data_buffer(ctx, 0, 0, 0);
        tcp_update_epoll(c);
        return 0;
    }

    size_t send_n = (c->up_len < max_len) ? c->up_len : max_len;
    bool will_empty = (send_n == c->up_len);
    int is_fin = (will_empty && c->local_eof && !c->quic_fin_sent) ? 1 : 0;
    int is_active = will_empty ? 0 : 1;
    uint8_t *dst = picoquic_provide_stream_data_buffer(ctx, send_n, is_fin, is_active);
    if (!dst) return -1;
    memcpy(dst, c->up_buf + c->up_off, send_n);
    c->up_off += send_n;
    c->up_len -= send_n;
    if (c->up_len == 0) {
        c->up_off = 0;
    }
    if (is_fin) {
        c->quic_fin_sent = true;
    }
    c->last_active_ms = h2_now_ms();
    if (will_empty && !c->local_eof) {
        tcp_update_epoll(c);
    } else if (is_fin) {
        tcp_check_done(c);
    }
    return 0;
}

static void tcp_on_local_out(h2_tcp_conn_t *c) {
    while (c->down_len > 0 && !c->dead && c->fd >= 0) {
        ssize_t n = send(c->fd, c->down_buf + c->down_off, c->down_len, MSG_NOSIGNAL);
        if (n > 0) {
            c->down_off += (size_t)n;
            c->down_len -= (size_t)n;
            c->last_active_ms = h2_now_ms();
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            break;
        } else {
            tcp_conn_mark_dead(c, true);
            return;
        }
    }
    if (c->down_len == 0) {
        c->down_off = 0;
        /* Release overflow buffer once drained to keep idle RAM tiny */
        if (c->down_buf && c->down_cap > 8192U) {
            free(c->down_buf);
            c->down_buf = NULL;
            c->down_cap = 0;
        }
        tcp_maybe_open_fc(c);
        tcp_update_epoll(c);
        tcp_check_done(c);
    }
}

static int socks5_process(h2_tcp_conn_t *c) {
    while (c->state == TCP_ST_SOCKS_GREET || c->state == TCP_ST_SOCKS_REQ) {
        if (c->state == TCP_ST_SOCKS_GREET) {
            if (c->hs_len < 2) return 0;
            if (c->hs_buf[0] != 0x05) return -1;
            size_t nmethods = c->hs_buf[1];
            if (c->hs_len < 2 + nmethods) return 0;
            bool has_noauth = false;
            for (size_t i = 0; i < nmethods; i++) {
                if (c->hs_buf[2 + i] == 0x00) has_noauth = true;
            }
            if (!has_noauth) {
                uint8_t rej[2] = {0x05, 0xff};
                (void)tcp_write_down(c, rej, 2);
                return -1;
            }
            uint8_t ok[2] = {0x05, 0x00};
            if (tcp_write_down(c, ok, 2) != 0) return -1;
            size_t consumed = 2 + nmethods;
            if (c->hs_len > consumed) {
                memmove(c->hs_buf, c->hs_buf + consumed, c->hs_len - consumed);
            }
            c->hs_len -= consumed;
            c->state = TCP_ST_SOCKS_REQ;
        } else {
            if (c->hs_len < 4) return 0;
            if (c->hs_buf[0] != 0x05 || c->hs_buf[2] != 0x00) return -1;
            if (c->hs_buf[1] != 0x01) { /* only CONNECT */
                (void)tcp_send_socks5_reply(c, 0x07);
                return -1;
            }
            uint8_t atyp = c->hs_buf[3];
            size_t req_total = 0;
            char host[256];
            if (atyp == 0x01) {
                req_total = 4 + 4 + 2;
                if (c->hs_len < req_total) return 0;
                if (!inet_ntop(AF_INET, c->hs_buf + 4, host, sizeof(host))) return -1;
                uint16_t port = (uint16_t)(((uint16_t)c->hs_buf[8] << 8) | c->hs_buf[9]);
                snprintf(c->target_addr, sizeof(c->target_addr), "%s:%u", host, (unsigned)port);
            } else if (atyp == 0x03) {
                if (c->hs_len < 5) return 0;
                size_t dlen = c->hs_buf[4];
                if (dlen == 0 || dlen >= sizeof(host)) return -1;
                req_total = 4 + 1 + dlen + 2;
                if (c->hs_len < req_total) return 0;
                memcpy(host, c->hs_buf + 5, dlen);
                host[dlen] = '\0';
                uint16_t port = (uint16_t)(((uint16_t)c->hs_buf[5 + dlen] << 8) | c->hs_buf[6 + dlen]);
                snprintf(c->target_addr, sizeof(c->target_addr), "%s:%u", host, (unsigned)port);
            } else if (atyp == 0x04) {
                req_total = 4 + 16 + 2;
                if (c->hs_len < req_total) return 0;
                if (!inet_ntop(AF_INET6, c->hs_buf + 4, host, sizeof(host))) return -1;
                uint16_t port = (uint16_t)(((uint16_t)c->hs_buf[20] << 8) | c->hs_buf[21]);
                snprintf(c->target_addr, sizeof(c->target_addr), "[%s]:%u", host, (unsigned)port);
            } else {
                (void)tcp_send_socks5_reply(c, 0x08);
                return -1;
            }
            c->hs_len = 0;
            return tcp_open_h2_stream(c);
        }
    }
    return 0;
}

static void tcp_on_local_in(h2_tcp_conn_t *c) {
    if (c->dead || c->fd < 0) return;
    c->last_active_ms = h2_now_ms();

    if (c->state == TCP_ST_SOCKS_GREET || c->state == TCP_ST_SOCKS_REQ) {
        size_t room = sizeof(c->hs_buf) - c->hs_len;
        if (room == 0) {
            tcp_conn_mark_dead(c, false);
            return;
        }
        ssize_t n = recv(c->fd, c->hs_buf + c->hs_len, room, 0);
        if (n > 0) {
            c->hs_len += (size_t)n;
            if (socks5_process(c) != 0) {
                tcp_conn_mark_dead(c, true);
            }
        } else if (n == 0) {
            tcp_conn_mark_dead(c, false);
        } else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
            tcp_conn_mark_dead(c, false);
        }
        return;
    }

    if (c->state != TCP_ST_RELAY || c->up_len > 0 || c->local_eof) {
        tcp_update_epoll(c);
        return;
    }
    if (!c->up_buf) {
        c->up_buf = (uint8_t *)malloc(H2_UP_BUF_SIZE);
        if (!c->up_buf) {
            tcp_conn_mark_dead(c, true);
            return;
        }
    }
    ssize_t n = recv(c->fd, c->up_buf, H2_UP_BUF_SIZE, 0);
    if (n > 0) {
        c->up_off = 0;
        c->up_len = (size_t)n;
        if (c->stream_open && c->cnx) {
            (void)picoquic_mark_active_stream(c->cnx, c->stream_id, 1, c);
        }
        /* Backpressure: pause EPOLLIN until prepare_to_send drains up_buf */
        tcp_update_epoll(c);
    } else if (n == 0) {
        c->local_eof = true;
        if (c->stream_open && c->cnx && !c->quic_fin_sent) {
            (void)picoquic_mark_active_stream(c->cnx, c->stream_id, 1, c);
        }
        tcp_update_epoll(c);
        tcp_check_done(c);
    } else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
        tcp_conn_mark_dead(c, true);
    }
}

/* --- Outbound UDP datagram ring queue --- */

static int dgram_enqueue(h2_app_t *app, const uint8_t *data, size_t len) {
    if (len > H2_DGRAM_BUF_SIZE || app->dq_count >= H2_DGRAM_QUEUE_CAP) {
        app->stat_udp_drops++;
        return -1;
    }
    h2_dgram_item_t *it = &app->dgram_q[app->dq_tail];
    memcpy(it->data, data, len);
    it->len = (uint16_t)len;
    it->retries = 0;
    app->dq_tail = (app->dq_tail + 1U) % H2_DGRAM_QUEUE_CAP;
    app->dq_count++;
    if (app->cnx) {
        (void)picoquic_mark_datagram_ready(app->cnx, 1);
    }
    return 0;
}

static void dgram_queue_clear(h2_app_t *app) {
    app->dq_head = 0;
    app->dq_tail = 0;
    app->dq_count = 0;
}

static int handle_prepare_datagram(h2_app_t *app, void *ctx, size_t max_len) {
    while (app->dq_count > 0) {
        h2_dgram_item_t *it = &app->dgram_q[app->dq_head];
        if (it->len > max_len) {
            if (it->retries < 3) {
                it->retries++;
                (void)picoquic_provide_datagram_buffer_ex(ctx, 0, picoquic_datagram_active_any_path);
                return 0;
            }
            /* Drop oversized datagram instead of spinning forever */
            app->dq_head = (app->dq_head + 1U) % H2_DGRAM_QUEUE_CAP;
            app->dq_count--;
            app->stat_udp_drops++;
            continue;
        }
        picoquic_datagram_active_enum more =
            (app->dq_count > 1) ? picoquic_datagram_active_any_path : picoquic_datagram_not_active;
        uint8_t *dst = picoquic_provide_datagram_buffer_ex(ctx, it->len, more);
        if (!dst) return -1;
        memcpy(dst, it->data, it->len);
        app->dq_head = (app->dq_head + 1U) % H2_DGRAM_QUEUE_CAP;
        app->dq_count--;
        app->stat_udp_tx++;
        return 0;
    }
    (void)picoquic_provide_datagram_buffer_ex(ctx, 0, picoquic_datagram_not_active);
    return 0;
}

/* --- UDP sessions & TPROXY reply socket LRU cache --- */

static void udp_sessions_reset(h2_app_t *app) {
    if (!app->udp_sessions) return;
    memset(app->udp_sessions, 0, sizeof(h2_udp_session_t) * app->cfg->max_udp_sessions);
    h2_defrag_init(&app->defrag);
    dgram_queue_clear(app);
}

static int sockaddr_eq(const struct sockaddr_storage *a, const struct sockaddr_storage *b) {
    if (a->ss_family != b->ss_family) return 0;
    if (a->ss_family == AF_INET) {
        const struct sockaddr_in *x = (const struct sockaddr_in *)a;
        const struct sockaddr_in *y = (const struct sockaddr_in *)b;
        return x->sin_port == y->sin_port && x->sin_addr.s_addr == y->sin_addr.s_addr;
    }
    if (a->ss_family == AF_INET6) {
        const struct sockaddr_in6 *x = (const struct sockaddr_in6 *)a;
        const struct sockaddr_in6 *y = (const struct sockaddr_in6 *)b;
        return x->sin6_port == y->sin6_port &&
               memcmp(&x->sin6_addr, &y->sin6_addr, 16) == 0;
    }
    return 0;
}

static h2_udp_session_t *udp_get_or_create(h2_app_t *app, bool is_tproxy, int fwd_idx,
                                           const struct sockaddr_storage *client, socklen_t clen,
                                           const struct sockaddr_storage *orig_dst, socklen_t olen,
                                           uint64_t now_ms) {
    uint32_t max_n = app->cfg->max_udp_sessions;
    h2_udp_session_t *free_s = NULL;
    h2_udp_session_t *oldest = &app->udp_sessions[0];

    for (uint32_t i = 0; i < max_n; i++) {
        h2_udp_session_t *s = &app->udp_sessions[i];
        if (!s->in_use) {
            if (!free_s) free_s = s;
            continue;
        }
        if (s->is_tproxy == is_tproxy && s->fwd_idx == fwd_idx &&
            sockaddr_eq(&s->client_addr, client) &&
            (!is_tproxy || sockaddr_eq(&s->orig_dst, orig_dst))) {
            s->last_used_ms = now_ms;
            return s;
        }
        if (s->last_used_ms < oldest->last_used_ms) {
            oldest = s;
        }
    }

    h2_udp_session_t *s = free_s ? free_s : oldest;
    if (s->in_use) {
        h2_defrag_purge_session(&app->defrag, s->session_id);
    }
    memset(s, 0, sizeof(*s));
    s->in_use = true;
    s->is_tproxy = is_tproxy;
    s->fwd_idx = fwd_idx;
    if (app->next_udp_sid == 0) app->next_udp_sid = 1;
    s->session_id = app->next_udp_sid++;
    memcpy(&s->client_addr, client, clen);
    s->client_len = clen;
    if (orig_dst && olen > 0) {
        memcpy(&s->orig_dst, orig_dst, olen);
        s->orig_dst_len = olen;
    }
    s->last_used_ms = now_ms;
    return s;
}

static h2_udp_session_t *udp_find_by_sid(h2_app_t *app, uint32_t sid) {
    uint32_t max_n = app->cfg->max_udp_sessions;
    for (uint32_t i = 0; i < max_n; i++) {
        if (app->udp_sessions[i].in_use && app->udp_sessions[i].session_id == sid) {
            return &app->udp_sessions[i];
        }
    }
    return NULL;
}

static int tproxy_get_reply_sock(h2_app_t *app, const struct sockaddr_storage *src_addr,
                                 socklen_t src_len, uint64_t now_ms) {
    uint32_t cap = app->cfg->max_udp_tproxy_socks;
    int free_i = -1;
    int oldest_i = 0;

    for (uint32_t i = 0; i < cap; i++) {
        h2_tproxy_sock_t *ts = &app->tproxy_socks[i];
        if (ts->fd < 0) {
            if (free_i < 0) free_i = (int)i;
            continue;
        }
        if (sockaddr_eq(&ts->bound_addr, src_addr)) {
            ts->last_used_ms = now_ms;
            return ts->fd;
        }
        if (ts->last_used_ms < app->tproxy_socks[oldest_i].last_used_ms) {
            oldest_i = (int)i;
        }
    }

    int slot = (free_i >= 0) ? free_i : oldest_i;
    h2_tproxy_sock_t *ts = &app->tproxy_socks[slot];
    if (ts->fd >= 0) {
        close(ts->fd);
        ts->fd = -1;
    }
    int fd = socket(src_addr->ss_family, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#ifdef SO_REUSEPORT
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
#endif
    int sndbuf = (int)H2_INNER_UDP_BUF;
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
    if (setsockopt(fd, SOL_IP, IP_TRANSPARENT, &one, sizeof(one)) < 0) {
        H2_LOG_ERR("tproxy reply IP_TRANSPARENT failed: %s", strerror(errno));
        close(fd);
        return -1;
    }
    (void)h2_set_nonblock_cloexec(fd);
    if (bind(fd, (const struct sockaddr *)src_addr, src_len) < 0) {
        H2_LOG_DBG("tproxy reply bind failed: %s", strerror(errno));
        close(fd);
        return -1;
    }
    ts->fd = fd;
    memcpy(&ts->bound_addr, src_addr, src_len);
    ts->bound_len = src_len;
    ts->last_used_ms = now_ms;
    return fd;
}

static size_t effective_max_dgram_wire(h2_app_t *app) {
    size_t max_wire = app->cfg->max_dgram_payload;
    if (app->cnx) {
        const picoquic_tp_t *peer_tp = picoquic_get_transport_parameters(app->cnx, 0);
        if (peer_tp && peer_tp->max_datagram_frame_size > 0) {
            uint64_t pm = peer_tp->max_datagram_frame_size;
            if (pm > 16) pm -= 16; /* leave room for QUIC DATAGRAM frame hdr */
            if (pm < max_wire) max_wire = (size_t)pm;
        }
    }
    if (max_wire > H2_DGRAM_BUF_SIZE) max_wire = H2_DGRAM_BUF_SIZE;
    if (max_wire < 256) max_wire = 256;
    return max_wire;
}

static void udp_send_h2(h2_app_t *app, uint32_t sid, const char *dst_addr,
                        const uint8_t *payload, size_t plen) {
    if (app->state != CONN_READY || !app->udp_enabled || !app->cnx) return;
    size_t addr_len = strlen(dst_addr);
    size_t hdr_sz = h2_udp_header_size(addr_len);
    size_t max_wire = effective_max_dgram_wire(app);
    if (hdr_sz + 1 >= max_wire) {
        app->stat_udp_drops++;
        return;
    }

    uint8_t wire[H2_DGRAM_BUF_SIZE];
    h2_udp_msg_t m;
    memset(&m, 0, sizeof(m));
    m.session_id = sid;
    m.addr = (const uint8_t *)dst_addr;
    m.addr_len = addr_len;

    if (hdr_sz + plen <= max_wire) {
        m.packet_id = 0;
        m.frag_id = 0;
        m.frag_count = 1;
        m.data = payload;
        m.data_len = plen;
        int n = h2_udp_encode(&m, wire, sizeof(wire));
        if (n > 0) (void)dgram_enqueue(app, wire, (size_t)n);
        return;
    }

    size_t max_chunk = max_wire - hdr_sz;
    size_t frag_count = (plen + max_chunk - 1U) / max_chunk;
    if (frag_count > 16U) {
        app->stat_udp_drops++;
        return;
    }
    if (app->next_pkt_id == 0) app->next_pkt_id = 1;
    uint16_t pid = app->next_pkt_id++;
    for (size_t i = 0; i < frag_count; i++) {
        size_t off = i * max_chunk;
        size_t chunk = (plen - off < max_chunk) ? (plen - off) : max_chunk;
        m.packet_id = pid;
        m.frag_id = (uint8_t)i;
        m.frag_count = (uint8_t)frag_count;
        m.data = payload + off;
        m.data_len = chunk;
        int n = h2_udp_encode(&m, wire, sizeof(wire));
        if (n > 0) (void)dgram_enqueue(app, wire, (size_t)n);
    }
}

static void on_quic_datagram(h2_app_t *app, const uint8_t *bytes, size_t len) {
    h2_udp_msg_t m;
    if (h2_udp_decode(bytes, len, &m) != 0) return;

    uint64_t now_ms = h2_now_ms();
    const uint8_t *addr_p = NULL, *data_p = NULL;
    size_t addr_l = 0, data_l = 0;
    if (h2_defrag_feed(&app->defrag, &m, now_ms, &addr_p, &addr_l, &data_p, &data_l) != 1) {
        return;
    }

    h2_udp_session_t *s = udp_find_by_sid(app, m.session_id);
    if (!s) return;
    s->last_used_ms = now_ms;
    app->stat_udp_rx++;

    if (!s->is_tproxy) {
        int fd = app->udp_fwd[s->fwd_idx].fd;
        if (fd >= 0) {
            (void)sendto(fd, data_p, data_l, 0,
                         (const struct sockaddr *)&s->client_addr, s->client_len);
        }
        return;
    }

    /* TPROXY: spoof source address from reply addr string (fallback to orig_dst) */
    struct sockaddr_storage src = s->orig_dst;
    socklen_t src_len = s->orig_dst_len;
    char abuf[256];
    if (addr_l > 0 && addr_l < sizeof(abuf)) {
        memcpy(abuf, addr_p, addr_l);
        abuf[addr_l] = '\0';
        struct sockaddr_storage parsed;
        socklen_t plen = 0;
        if (h2_parse_ip_port(abuf, &parsed, &plen) == 0 && parsed.ss_family == s->client_addr.ss_family) {
            src = parsed;
            src_len = plen;
        }
    }
    int rfd = tproxy_get_reply_sock(app, &src, src_len, now_ms);
    if (rfd >= 0) {
        (void)sendto(rfd, data_p, data_l, 0,
                     (const struct sockaddr *)&s->client_addr, s->client_len);
    }
}

/* --- HTTP/3 auth & picoquic connection callback --- */

static void start_h3_auth(h2_app_t *app, picoquic_cnx_t *cnx) {
    if (app->state != CONN_CONNECTING || cnx != app->cnx) return;

    uint8_t ctrl[16];
    int ctrl_len = h2_h3_build_control_stream(ctrl, sizeof(ctrl));
    app->h3_ctrl_sid = picoquic_get_next_local_stream_id(cnx, 1);
    if (ctrl_len <= 0 || picoquic_add_to_stream(cnx, app->h3_ctrl_sid, ctrl, (size_t)ctrl_len, 0) != 0) {
        H2_LOG_ERR("failed to open H3 control stream");
        (void)picoquic_close(cnx, 0x101);
        return;
    }

    uint8_t req[4096];
    int req_len = h2_h3_build_auth_request(app->cfg->auth, 0, req, sizeof(req));
    app->h3_auth_sid = picoquic_get_next_local_stream_id(cnx, 0);
    h2_h3_auth_parser_init(&app->auth_parser);
    if (req_len <= 0 || picoquic_add_to_stream(cnx, app->h3_auth_sid, req, (size_t)req_len, 1) != 0) {
        H2_LOG_ERR("failed to send H3 auth request");
        (void)picoquic_close(cnx, 0x101);
        return;
    }
    app->state = CONN_AUTH_SENT;
    H2_LOG_DBG("H3 auth sent on sid=%llu (ctrl=%llu)",
               (unsigned long long)app->h3_auth_sid, (unsigned long long)app->h3_ctrl_sid);
}

static void schedule_reconnect(h2_app_t *app, uint64_t now_ms) {
    tcp_close_all_for_cnx(app, NULL);
    udp_sessions_reset(app);
    app->cnx = NULL;
    app->state = CONN_DISCONNECTED;
    app->udp_enabled = false;
    app->next_reconnect_ms = now_ms + app->backoff_ms;
    app->stat_reconnects++;
    H2_LOG_INFO("disconnected; reconnecting in %u ms", app->backoff_ms);
    if (app->backoff_ms < H2_BACKOFF_MAX_MS) {
        uint32_t nb = app->backoff_ms * 2U;
        app->backoff_ms = (nb > H2_BACKOFF_MAX_MS) ? H2_BACKOFF_MAX_MS : nb;
    }
}

static int h2_picoquic_cb(picoquic_cnx_t *cnx, uint64_t stream_id, uint8_t *bytes,
                          size_t length, picoquic_call_back_event_t event,
                          void *callback_ctx, void *stream_ctx) {
    h2_app_t *app = (h2_app_t *)callback_ctx;
    if (!app) return 0;

    switch (event) {
    case picoquic_callback_ready:
        if (cnx == app->cnx) {
            picoquic_enable_keep_alive(cnx, (uint64_t)app->cfg->keepalive_ms * 1000ULL);
            start_h3_auth(app, cnx);
        }
        break;

    case picoquic_callback_almost_ready:
        break;

    case picoquic_callback_stream_data:
    case picoquic_callback_stream_fin: {
        bool is_fin = (event == picoquic_callback_stream_fin);
        if (cnx == app->cnx && stream_id == app->h3_auth_sid) {
            if (app->state == CONN_AUTH_SENT) {
                int rc = h2_h3_auth_parser_feed(&app->auth_parser, bytes, length);
                if (rc < 0) {
                    H2_LOG_ERR("H3 auth response parse error");
                    (void)picoquic_close(cnx, 0x101);
                    schedule_reconnect(app, h2_now_ms());
                } else if (rc == 1) {
                    if (app->auth_parser.status == H2_AUTH_STATUS_OK) {
                        app->state = CONN_READY;
                        app->udp_enabled = app->auth_parser.udp_enabled;
                        app->backoff_ms = H2_BACKOFF_INIT_MS;
                        app->stat_auth_ms = h2_now_ms() - app->connect_start_ms;
                        H2_LOG_INFO("H2 auth OK in %llums (udp=%d, cc_rx=%llu%s)",
                                    (unsigned long long)app->stat_auth_ms,
                                    app->udp_enabled ? 1 : 0,
                                    (unsigned long long)app->auth_parser.cc_rx,
                                    app->auth_parser.cc_rx_auto ? " auto" : "");
                    } else {
                        H2_LOG_ERR("H2 auth rejected: HTTP status %d", app->auth_parser.status);
                        (void)picoquic_close(cnx, 0x101);
                        schedule_reconnect(app, h2_now_ms());
                    }
                } else if (is_fin) {
                    H2_LOG_ERR("H3 auth stream closed before headers completed");
                    (void)picoquic_close(cnx, 0x101);
                    schedule_reconnect(app, h2_now_ms());
                }
            }
            break;
        }
        /* Ignore peer unidirectional H3 control/QPACK streams */
        if ((stream_id & 0x03ULL) == 3ULL) {
            break;
        }
        h2_tcp_conn_t *c = (h2_tcp_conn_t *)stream_ctx;
        if (c && !c->dead && c->cnx == cnx && c->stream_id == stream_id) {
            tcp_handle_stream_data(c, bytes, length, is_fin);
        }
        break;
    }

    case picoquic_callback_prepare_to_send: {
        h2_tcp_conn_t *c = (h2_tcp_conn_t *)stream_ctx;
        if (c && !c->dead && c->cnx == cnx && c->stream_id == stream_id) {
            return tcp_handle_prepare_to_send(c, bytes, length);
        }
        (void)picoquic_provide_stream_data_buffer(bytes, 0, 0, 0);
        break;
    }

    case picoquic_callback_stream_reset:
    case picoquic_callback_stop_sending: {
        h2_tcp_conn_t *c = (h2_tcp_conn_t *)stream_ctx;
        if (c && !c->dead && c->cnx == cnx && c->stream_id == stream_id) {
            tcp_conn_mark_dead(c, true);
        }
        break;
    }

    case picoquic_callback_stream_released:
        /* Memory ownership remains with h2_tcp_conn_t dead list */
        break;

    case picoquic_callback_datagram:
        if (cnx == app->cnx) {
            on_quic_datagram(app, bytes, length);
        }
        break;

    case picoquic_callback_prepare_datagram:
        if (cnx == app->cnx) {
            return handle_prepare_datagram(app, bytes, length);
        }
        (void)picoquic_provide_datagram_buffer_ex(bytes, 0, picoquic_datagram_not_active);
        break;

    case picoquic_callback_close:
    case picoquic_callback_application_close:
    case picoquic_callback_stateless_reset:
        if (cnx == app->cnx) {
            H2_LOG_INFO("QUIC closed (event=%d, local=%llu, remote=%llu, app=%llu)",
                        (int)event,
                        (unsigned long long)picoquic_get_local_error(cnx),
                        (unsigned long long)picoquic_get_remote_error(cnx),
                        (unsigned long long)picoquic_get_application_error(cnx));
            schedule_reconnect(app, h2_now_ms());
        }
        break;

    default:
        break;
    }
    return 0;
}

/* --- Connection establishment --- */

static int start_quic_connect(h2_app_t *app) {
    uint64_t now_us = h2_now_us();
    uint64_t now_ms = now_us / 1000ULL;

    picoquic_cnx_t *cnx = picoquic_create_client_cnx(
        app->quic, (struct sockaddr *)&app->server_addr, now_us,
        0 /* default QUIC v1 */, app->server_sni, "h3",
        h2_picoquic_cb, app);
    if (!cnx) {
        H2_LOG_ERR("picoquic_create_client_cnx failed");
        app->next_reconnect_ms = now_ms + app->backoff_ms;
        return -1;
    }
    /* picoquic_create_client_cnx already calls picoquic_start_client_cnx internally! */
    picoquic_enable_keep_alive(cnx, (uint64_t)app->cfg->keepalive_ms * 1000ULL);
    app->cnx = cnx;
    app->state = CONN_CONNECTING;
    app->connect_start_ms = now_ms;
    app->udp_enabled = false;
    H2_LOG_INFO("connecting to %s (sni=%s)", app->cfg->server, app->server_sni);
    return 0;
}

/* --- Socket setup --- */

static int create_tcp_listener(const char *addr_str) {
    struct sockaddr_storage ss;
    socklen_t slen = 0;
    char host[256];
    uint16_t port = 0;
    if (h2_parse_hostport(addr_str, host, sizeof(host), &port) != 0) return -1;
    if (h2_resolve_hostport(host, port, SOCK_STREAM, &ss, &slen) != 0) return -1;

    int fd = socket(ss.ss_family, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    (void)h2_set_nonblock_cloexec(fd);
    if (bind(fd, (const struct sockaddr *)&ss, slen) < 0) {
        H2_LOG_ERR("TCP bind %s failed: %s", addr_str, strerror(errno));
        close(fd);
        return -1;
    }
    if (listen(fd, 64) < 0) {
        H2_LOG_ERR("TCP listen %s failed: %s", addr_str, strerror(errno));
        close(fd);
        return -1;
    }
    return fd;
}

static int create_udp_listener(const char *addr_str, bool transparent, uint32_t buf_bytes) {
    struct sockaddr_storage ss;
    socklen_t slen = 0;
    char host[256];
    uint16_t port = 0;
    if (h2_parse_hostport(addr_str, host, sizeof(host), &port) != 0) return -1;
    if (h2_resolve_hostport(host, port, SOCK_DGRAM, &ss, &slen) != 0) return -1;

    int fd = socket(ss.ss_family, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (buf_bytes > 0) {
        int bv = (int)buf_bytes;
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bv, sizeof(bv));
        (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &bv, sizeof(bv));
    }
    if (transparent) {
        int sndbuf = (int)H2_INNER_UDP_BUF;
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
    if (setsockopt(fd, SOL_IP, IP_TRANSPARENT, &one, sizeof(one)) < 0) {
            H2_LOG_ERR("UDP IP_TRANSPARENT on %s failed: %s", addr_str, strerror(errno));
            close(fd);
            return -1;
        }
        if (setsockopt(fd, SOL_IP, IP_RECVORIGDSTADDR, &one, sizeof(one)) < 0) {
            H2_LOG_ERR("UDP IP_RECVORIGDSTADDR on %s failed: %s", addr_str, strerror(errno));
            close(fd);
            return -1;
        }
    }
    (void)h2_set_nonblock_cloexec(fd);
    if (bind(fd, (const struct sockaddr *)&ss, slen) < 0) {
        H2_LOG_ERR("UDP bind %s failed: %s", addr_str, strerror(errno));
        close(fd);
        return -1;
    }
    return fd;
}

static void accept_local_tcp(h2_app_t *app, int listen_fd, h2_tag_kind_t kind, int rule_idx) {
    for (int i = 0; i < 16; i++) {
        struct sockaddr_storage peer;
        socklen_t plen = sizeof(peer);
        int fd = accept(listen_fd, (struct sockaddr *)&peer, &plen);
        if (fd < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) break;
            break;
        }
        if (app->tcp_count >= app->cfg->max_tcp_conns || app->state != CONN_READY) {
            close(fd);
            continue;
        }
        int one = 1;
        (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        (void)h2_set_nonblock_cloexec(fd);

        h2_tcp_conn_t *c = (h2_tcp_conn_t *)calloc(1, sizeof(*c));
        if (!c) {
            close(fd);
            continue;
        }
        c->tag.kind = TAG_TCP_CONN;
        c->app = app;
        c->fd = fd;
        c->last_active_ms = h2_now_ms();

        /* Add to active list */
        c->next = app->tcp_head;
        if (app->tcp_head) app->tcp_head->prev = c;
        app->tcp_head = c;
        app->tcp_count++;

        if (kind == TAG_SOCKS5_LISTEN) {
            c->is_socks5 = true;
            c->state = TCP_ST_SOCKS_GREET;
            c->ep_events = EPOLLIN | EPOLLRDHUP;
            if (ep_add(app, fd, c->ep_events, &c->tag) != 0) {
                tcp_conn_mark_dead(c, false);
            }
            continue;
        }

        if (kind == TAG_TCP_REDIR_LISTEN) {
            struct sockaddr_in orig;
            socklen_t olen = sizeof(orig);
            if (getsockopt(fd, SOL_IP, SO_ORIGINAL_DST, &orig, &olen) != 0) {
                H2_LOG_DBG("SO_ORIGINAL_DST failed: %s", strerror(errno));
                tcp_conn_mark_dead(c, false);
                continue;
            }
            if (h2_format_sockaddr((const struct sockaddr *)&orig,
                                   c->target_addr, sizeof(c->target_addr)) < 0) {
                tcp_conn_mark_dead(c, false);
                continue;
            }
        } else {
            strncpy(c->target_addr, app->cfg->tcp_forwards[rule_idx].remote,
                    sizeof(c->target_addr) - 1);
        }

        c->ep_events = EPOLLRDHUP;
        if (ep_add(app, fd, c->ep_events, &c->tag) != 0 || tcp_open_h2_stream(c) != 0) {
            tcp_conn_mark_dead(c, true);
        }
    }
}

static void read_udp_fwd(h2_app_t *app, int rule_idx) {
    int fd = app->udp_fwd[rule_idx].fd;
    const char *remote = app->cfg->udp_forwards[rule_idx].remote;
    uint8_t buf[H2_MAX_UDP_SIZE];
    uint64_t now_ms = h2_now_ms();

    for (int i = 0; i < 16; i++) {
        struct sockaddr_storage cli;
        socklen_t clen = sizeof(cli);
        ssize_t n = recvfrom(fd, buf, sizeof(buf), 0, (struct sockaddr *)&cli, &clen);
        if (n <= 0) break;
        if (app->state != CONN_READY || !app->udp_enabled) continue;
        h2_udp_session_t *s = udp_get_or_create(app, false, rule_idx, &cli, clen, NULL, 0, now_ms);
        udp_send_h2(app, s->session_id, remote, buf, (size_t)n);
    }
}

static void read_udp_tproxy(h2_app_t *app) {
    int fd = app->udp_tproxy_fd;
    if (!app->tproxy_rx_bufs || !app->tproxy_cbufs) return;
    uint64_t now_ms = h2_now_ms();

    for (uint32_t i = 0; i < H2_TPROXY_BATCH; i++) {
        app->tproxy_iovs[i].iov_base = app->tproxy_rx_bufs + (size_t)i * H2_MAX_UDP_SIZE;
        app->tproxy_iovs[i].iov_len = H2_MAX_UDP_SIZE;
        app->tproxy_msgs[i].msg_hdr.msg_name = &app->tproxy_addrs[i];
        app->tproxy_msgs[i].msg_hdr.msg_namelen = sizeof(struct sockaddr_storage);
        app->tproxy_msgs[i].msg_hdr.msg_iov = &app->tproxy_iovs[i];
        app->tproxy_msgs[i].msg_hdr.msg_iovlen = 1;
        app->tproxy_msgs[i].msg_hdr.msg_control = app->tproxy_cbufs + (size_t)i * 128U;
        app->tproxy_msgs[i].msg_hdr.msg_controllen = 128U;
        app->tproxy_msgs[i].msg_hdr.msg_flags = 0;
        app->tproxy_msgs[i].msg_len = 0;
    }

    int count = recvmmsg(fd, app->tproxy_msgs, H2_TPROXY_BATCH, MSG_DONTWAIT, NULL);
    if (count <= 0) return;
    if (app->state != CONN_READY || !app->udp_enabled) return;

    for (int i = 0; i < count; i++) {
        struct msghdr *msg = &app->tproxy_msgs[i].msg_hdr;
        size_t n = app->tproxy_msgs[i].msg_len;
        if (n == 0) continue;

        struct sockaddr_storage orig;
        socklen_t olen = 0;
        bool found_orig = false;
        for (struct cmsghdr *cm = CMSG_FIRSTHDR(msg); cm; cm = CMSG_NXTHDR(msg, cm)) {
            if (cm->cmsg_level == SOL_IP && cm->cmsg_type == IP_ORIGDSTADDR &&
                cm->cmsg_len >= CMSG_LEN(sizeof(struct sockaddr_in))) {
                memcpy(&orig, CMSG_DATA(cm), sizeof(struct sockaddr_in));
                olen = sizeof(struct sockaddr_in);
                found_orig = true;
                break;
            }
        }
        if (!found_orig) continue;

        char dst_str[128];
        if (h2_format_sockaddr((const struct sockaddr *)&orig, dst_str, sizeof(dst_str)) < 0) {
            continue;
        }
        h2_udp_session_t *s = udp_get_or_create(app, true, -1,
                                                &app->tproxy_addrs[i], msg->msg_namelen,
                                                &orig, olen, now_ms);
        udp_send_h2(app, s->session_id, dst_str,
                    app->tproxy_rx_bufs + (size_t)i * H2_MAX_UDP_SIZE, n);
    }
}

/* --- QUIC socket I/O (bounded batch recvmmsg + sendmmsg) --- */

static void quic_flush_tx(h2_app_t *app) {
    if (!app->quic) return;
    uint32_t batch = app->cfg->batch_size;
    uint64_t now_us = h2_now_us();

    for (int round = 0; round < 4; round++) {
        uint32_t count = 0;
        while (count < batch) {
            size_t send_len = 0;
            struct sockaddr_storage addr_from;
            int if_index = 0;
            picoquic_connection_id_t log_cid;
            picoquic_cnx_t *last_cnx = NULL;

            int rc = picoquic_prepare_next_packet(
                app->quic, now_us,
                app->tx_bufs + count * H2_PKT_BUF_SIZE, H2_PKT_BUF_SIZE,
                &send_len, &app->tx_addrs[count], &addr_from, &if_index,
                &log_cid, &last_cnx);
            if (rc != 0 || send_len == 0) break;

            app->tx_iovs[count].iov_base = app->tx_bufs + count * H2_PKT_BUF_SIZE;
            app->tx_iovs[count].iov_len = send_len;
            app->tx_msgs[count].msg_hdr.msg_name = &app->tx_addrs[count];
            app->tx_msgs[count].msg_hdr.msg_namelen =
                (app->tx_addrs[count].ss_family == AF_INET6)
                    ? sizeof(struct sockaddr_in6)
                    : sizeof(struct sockaddr_in);
            app->tx_msgs[count].msg_hdr.msg_iov = &app->tx_iovs[count];
            app->tx_msgs[count].msg_hdr.msg_iovlen = 1;
            app->tx_msgs[count].msg_hdr.msg_control = NULL;
            app->tx_msgs[count].msg_hdr.msg_controllen = 0;
            app->tx_msgs[count].msg_hdr.msg_flags = 0;
            app->tx_msgs[count].msg_len = 0;
            app->stat_tx_bytes += send_len;
            count++;
        }
        if (count == 0) break;

        int sent = sendmmsg(app->quic_fd, app->tx_msgs, count, 0);
        if (sent > 0) {
            app->stat_tx_pkts += (uint64_t)sent;
        }
        if (count < batch) break;
    }
}

static bool quic_read_rx(h2_app_t *app) {
    uint32_t batch = app->cfg->batch_size;
    bool hit_cap = false;

    for (int loop = 0; loop < H2_MAX_EPOLL_RX_LOOP; loop++) {
        for (uint32_t i = 0; i < batch; i++) {
            app->rx_iovs[i].iov_base = app->rx_bufs + i * H2_PKT_BUF_SIZE;
            app->rx_iovs[i].iov_len = H2_PKT_BUF_SIZE;
            app->rx_msgs[i].msg_hdr.msg_name = &app->rx_addrs[i];
            app->rx_msgs[i].msg_hdr.msg_namelen = sizeof(struct sockaddr_storage);
            app->rx_msgs[i].msg_hdr.msg_iov = &app->rx_iovs[i];
            app->rx_msgs[i].msg_hdr.msg_iovlen = 1;
            app->rx_msgs[i].msg_hdr.msg_control = NULL;
            app->rx_msgs[i].msg_hdr.msg_controllen = 0;
            app->rx_msgs[i].msg_hdr.msg_flags = 0;
            app->rx_msgs[i].msg_len = 0;
        }

        int n = recvmmsg(app->quic_fd, app->rx_msgs, batch, MSG_DONTWAIT, NULL);
        if (n <= 0) {
            hit_cap = false;
            break;
        }

        uint64_t now_us = h2_now_us();
        for (int i = 0; i < n; i++) {
            size_t plen = app->rx_msgs[i].msg_len;
            app->stat_rx_pkts++;
            app->stat_rx_bytes += plen;
            (void)picoquic_incoming_packet(
                app->quic,
                app->rx_bufs + (size_t)i * H2_PKT_BUF_SIZE, plen,
                (struct sockaddr *)&app->rx_addrs[i],
                (struct sockaddr *)&app->local_udp_addr,
                0, 0, now_us);
        }
        /* Flush ACKs immediately after every bounded batch to avoid amplification */
        quic_flush_tx(app);

        if ((uint32_t)n < batch) {
            hit_cap = false;
            break;
        }
        hit_cap = true;
    }
    return hit_cap;
}

/* --- Periodic timers --- */

static void sweep_timers(h2_app_t *app, uint64_t now_ms) {
    if (app->state == CONN_DISCONNECTED && now_ms >= app->next_reconnect_ms) {
        (void)start_quic_connect(app);
    } else if ((app->state == CONN_CONNECTING || app->state == CONN_AUTH_SENT) &&
               (now_ms - app->connect_start_ms) > H2_AUTH_TIMEOUT_MS) {
        H2_LOG_ERR("connect/auth timeout after %u ms", H2_AUTH_TIMEOUT_MS);
        if (app->cnx) (void)picoquic_close(app->cnx, 0x101);
        schedule_reconnect(app, now_ms);
    }

    if (now_ms - app->last_sweep_ms >= 5000U) {
        app->last_sweep_ms = now_ms;
        uint32_t max_u = app->cfg->max_udp_sessions;
        for (uint32_t i = 0; i < max_u; i++) {
            h2_udp_session_t *s = &app->udp_sessions[i];
            if (!s->in_use) continue;
            uint32_t to = s->is_tproxy ? app->cfg->udp_tproxy_timeout_ms : app->cfg->udp_timeout_ms;
            if ((now_ms - s->last_used_ms) > to) {
                h2_defrag_purge_session(&app->defrag, s->session_id);
                s->in_use = false;
            }
        }
        /* Close idle transparent UDP reply sockets */
        if (app->tproxy_socks) {
            uint32_t max_ts = app->cfg->max_udp_tproxy_socks;
            for (uint32_t i = 0; i < max_ts; i++) {
                h2_tproxy_sock_t *ts = &app->tproxy_socks[i];
                if (ts->fd >= 0 && (now_ms - ts->last_used_ms) > H2_TPROXY_SOCK_IDLE) {
                    close(ts->fd);
                    ts->fd = -1;
                }
            }
        }
        /* Reap stale/half-open LAN TCP connections */
        h2_tcp_conn_t *c = app->tcp_head;
        while (c) {
            h2_tcp_conn_t *nxt = c->next;
            if (!c->dead && (now_ms - c->last_active_ms) > H2_TCP_IDLE_MS) {
                H2_LOG_DBG("reaping idle tcp conn sid=%llu (%s)",
                           (unsigned long long)c->stream_id, c->target_addr);
                tcp_conn_mark_dead(c, true);
            }
            c = nxt;
        }
    }

    if (app->cfg->stats_interval_sec > 0 &&
        (now_ms - app->last_stats_ms) >= (uint64_t)app->cfg->stats_interval_sec * 1000ULL) {
        app->last_stats_ms = now_ms;
        fprintf(stderr,
                "H2_STATS state=%d tcp=%u opened=%llu rx_pkts=%llu rx_B=%llu "
                "tx_pkts=%llu tx_B=%llu udp_tx=%llu udp_rx=%llu udp_drop=%llu "
                "dgram_q=%u reconn=%llu auth_ms=%llu\n",
                (int)app->state, app->tcp_count,
                (unsigned long long)app->stat_tcp_opened,
                (unsigned long long)app->stat_rx_pkts,
                (unsigned long long)app->stat_rx_bytes,
                (unsigned long long)app->stat_tx_pkts,
                (unsigned long long)app->stat_tx_bytes,
                (unsigned long long)app->stat_udp_tx,
                (unsigned long long)app->stat_udp_rx,
                (unsigned long long)app->stat_udp_drops,
                app->dq_count,
                (unsigned long long)app->stat_reconnects,
                (unsigned long long)app->stat_auth_ms);
    }
}

static void cleanup_app(h2_app_t *app) {
    tcp_close_all_for_cnx(app, NULL);
    tcp_conn_reap_dead(app);

    if (app->cnx) {
        (void)picoquic_close(app->cnx, 0x100);
        quic_flush_tx(app);
        app->cnx = NULL;
    }
    if (app->quic) {
        picoquic_free(app->quic);
        app->quic = NULL;
    }
    if (app->verifier_inited) {
        ptls_openssl_dispose_verify_certificate(&app->verifier);
        app->verifier_inited = false;
    }

    if (app->socks5_fd >= 0) close(app->socks5_fd);
    if (app->tcp_redir_fd >= 0) close(app->tcp_redir_fd);
    if (app->udp_tproxy_fd >= 0) close(app->udp_tproxy_fd);
    for (int i = 0; i < H2_MAX_FORWARDS; i++) {
        if (app->tcp_fwd[i].fd >= 0) close(app->tcp_fwd[i].fd);
        if (app->udp_fwd[i].fd >= 0) close(app->udp_fwd[i].fd);
    }
    if (app->tproxy_socks) {
        for (uint32_t i = 0; i < app->cfg->max_udp_tproxy_socks; i++) {
            if (app->tproxy_socks[i].fd >= 0) close(app->tproxy_socks[i].fd);
        }
        free(app->tproxy_socks);
    }
    free(app->udp_sessions);
    free(app->dgram_q);
    free(app->tproxy_rx_bufs);
    free(app->tproxy_cbufs);
    free(app->rx_bufs);
    free(app->tx_bufs);
    if (app->quic_fd >= 0) close(app->quic_fd);
    if (app->epoll_fd >= 0) close(app->epoll_fd);
}

int h2_run(const h2_config_t *cfg) {
    signal(SIGPIPE, SIG_IGN);
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);

    if (cfg->pin_cpu >= 0) {
        cpu_set_t cpuset;
        CPU_ZERO(&cpuset);
        CPU_SET(cfg->pin_cpu, &cpuset);
        if (sched_setaffinity(0, sizeof(cpuset), &cpuset) != 0) {
            H2_LOG_ERR("sched_setaffinity cpu=%d failed: %s", cfg->pin_cpu, strerror(errno));
        } else {
            H2_LOG_INFO("pinned to CPU %d", cfg->pin_cpu);
        }
    }

    h2_app_t app;
    memset(&app, 0, sizeof(app));
    app.cfg = cfg;
    app.epoll_fd = -1;
    app.quic_fd = -1;
    app.socks5_fd = -1;
    app.tcp_redir_fd = -1;
    app.udp_tproxy_fd = -1;
    app.backoff_ms = H2_BACKOFF_INIT_MS;
    app.next_udp_sid = 1;
    app.next_pkt_id = 1;
    for (int i = 0; i < H2_MAX_FORWARDS; i++) {
        app.tcp_fwd[i].fd = -1;
        app.udp_fwd[i].fd = -1;
    }
    h2_defrag_init(&app.defrag);

    app.udp_sessions = (h2_udp_session_t *)calloc(cfg->max_udp_sessions, sizeof(h2_udp_session_t));
    app.tproxy_socks = (h2_tproxy_sock_t *)calloc(cfg->max_udp_tproxy_socks, sizeof(h2_tproxy_sock_t));
    app.dgram_q = (h2_dgram_item_t *)calloc(H2_DGRAM_QUEUE_CAP, sizeof(h2_dgram_item_t));
    app.rx_bufs = (uint8_t *)malloc((size_t)cfg->batch_size * H2_PKT_BUF_SIZE);
    app.tx_bufs = (uint8_t *)malloc((size_t)cfg->batch_size * H2_PKT_BUF_SIZE);
    if (cfg->has_udp_tproxy) {
        app.tproxy_rx_bufs = (uint8_t *)malloc((size_t)H2_TPROXY_BATCH * H2_MAX_UDP_SIZE);
        app.tproxy_cbufs = (uint8_t *)malloc((size_t)H2_TPROXY_BATCH * 128U);
    }
    if (!app.udp_sessions || !app.tproxy_socks || !app.dgram_q || !app.rx_bufs || !app.tx_bufs ||
        (cfg->has_udp_tproxy && (!app.tproxy_rx_bufs || !app.tproxy_cbufs))) {
        H2_LOG_ERR("out of memory");
        cleanup_app(&app);
        return 1;
    }
    for (uint32_t i = 0; i < cfg->max_udp_tproxy_socks; i++) {
        app.tproxy_socks[i].fd = -1;
    }

    char srv_host[256];
    uint16_t srv_port = 0;
    if (h2_parse_hostport(cfg->server, srv_host, sizeof(srv_host), &srv_port) != 0 ||
        h2_resolve_hostport(srv_host, srv_port, SOCK_DGRAM, &app.server_addr, &app.server_addr_len) != 0) {
        cleanup_app(&app);
        return 1;
    }
    strncpy(app.server_sni, cfg->tls_sni[0] ? cfg->tls_sni : srv_host, sizeof(app.server_sni) - 1);

    app.epoll_fd = epoll_create1(EPOLL_CLOEXEC);
    if (app.epoll_fd < 0) {
        H2_LOG_ERR("epoll_create1 failed: %s", strerror(errno));
        cleanup_app(&app);
        return 1;
    }

    /* Outer QUIC UDP socket */
    app.quic_fd = socket(app.server_addr.ss_family, SOCK_DGRAM, 0);
    if (app.quic_fd < 0) {
        H2_LOG_ERR("quic socket failed: %s", strerror(errno));
        cleanup_app(&app);
        return 1;
    }
    (void)h2_set_nonblock_cloexec(app.quic_fd);
    if (cfg->sock_buf_bytes > 0) {
        int bv = (int)cfg->sock_buf_bytes;
        (void)setsockopt(app.quic_fd, SOL_SOCKET, SO_RCVBUF, &bv, sizeof(bv));
        (void)setsockopt(app.quic_fd, SOL_SOCKET, SO_SNDBUF, &bv, sizeof(bv));
    }
    int actual_rcvbuf = 0, actual_sndbuf = 0;
    socklen_t optl = sizeof(int);
    (void)getsockopt(app.quic_fd, SOL_SOCKET, SO_RCVBUF, &actual_rcvbuf, &optl);
    optl = sizeof(int);
    (void)getsockopt(app.quic_fd, SOL_SOCKET, SO_SNDBUF, &actual_sndbuf, &optl);
    memset(&app.local_udp_addr, 0, sizeof(app.local_udp_addr));
    app.local_udp_addr.ss_family = app.server_addr.ss_family;
    socklen_t llen = (app.server_addr.ss_family == AF_INET6)
                         ? sizeof(struct sockaddr_in6)
                         : sizeof(struct sockaddr_in);
    if (bind(app.quic_fd, (const struct sockaddr *)&app.local_udp_addr, llen) < 0 ||
        getsockname(app.quic_fd, (struct sockaddr *)&app.local_udp_addr, &llen) < 0) {
        H2_LOG_ERR("quic socket bind failed: %s", strerror(errno));
        cleanup_app(&app);
        return 1;
    }
    app.quic_tag.kind = TAG_QUIC;
    if (ep_add(&app, app.quic_fd, EPOLLIN, &app.quic_tag) != 0) {
        cleanup_app(&app);
        return 1;
    }

    /* Setup listeners */
    if (cfg->has_socks5) {
        app.socks5_fd = create_tcp_listener(cfg->socks5_listen);
        app.socks5_tag.kind = TAG_SOCKS5_LISTEN;
        if (app.socks5_fd < 0 || ep_add(&app, app.socks5_fd, EPOLLIN, &app.socks5_tag) != 0) {
            cleanup_app(&app);
            return 1;
        }
        H2_LOG_INFO("socks5 listening on %s", cfg->socks5_listen);
    }
    if (cfg->has_tcp_redirect) {
        app.tcp_redir_fd = create_tcp_listener(cfg->tcp_redirect_listen);
        app.tcp_redir_tag.kind = TAG_TCP_REDIR_LISTEN;
        if (app.tcp_redir_fd < 0 || ep_add(&app, app.tcp_redir_fd, EPOLLIN, &app.tcp_redir_tag) != 0) {
            cleanup_app(&app);
            return 1;
        }
        H2_LOG_INFO("tcpRedirect listening on %s", cfg->tcp_redirect_listen);
    }
    for (int i = 0; i < cfg->tcp_forward_count; i++) {
        app.tcp_fwd[i].fd = create_tcp_listener(cfg->tcp_forwards[i].listen);
        app.tcp_fwd[i].tag.kind = TAG_TCP_FWD_LISTEN;
        app.tcp_fwd[i].tag.idx = i;
        app.tcp_fwd[i].rule_idx = i;
        if (app.tcp_fwd[i].fd < 0 || ep_add(&app, app.tcp_fwd[i].fd, EPOLLIN, &app.tcp_fwd[i].tag) != 0) {
            cleanup_app(&app);
            return 1;
        }
        H2_LOG_INFO("tcpForward %s -> %s", cfg->tcp_forwards[i].listen, cfg->tcp_forwards[i].remote);
    }
    for (int i = 0; i < cfg->udp_forward_count; i++) {
        app.udp_fwd[i].fd = create_udp_listener(cfg->udp_forwards[i].listen, false, H2_INNER_UDP_BUF);
        app.udp_fwd[i].tag.kind = TAG_UDP_FWD_LISTEN;
        app.udp_fwd[i].tag.idx = i;
        app.udp_fwd[i].rule_idx = i;
        if (app.udp_fwd[i].fd < 0 || ep_add(&app, app.udp_fwd[i].fd, EPOLLIN, &app.udp_fwd[i].tag) != 0) {
            cleanup_app(&app);
            return 1;
        }
        H2_LOG_INFO("udpForward %s -> %s", cfg->udp_forwards[i].listen, cfg->udp_forwards[i].remote);
    }
    if (cfg->has_udp_tproxy) {
        app.udp_tproxy_fd = create_udp_listener(cfg->udp_tproxy_listen, true, H2_INNER_UDP_BUF);
        app.udp_tproxy_tag.kind = TAG_UDP_TPROXY_LISTEN;
        if (app.udp_tproxy_fd < 0 || ep_add(&app, app.udp_tproxy_fd, EPOLLIN, &app.udp_tproxy_tag) != 0) {
            cleanup_app(&app);
            return 1;
        }
        H2_LOG_INFO("udpTProxy listening on %s (batch=%u, socks=%u)",
                    cfg->udp_tproxy_listen, H2_TPROXY_BATCH, cfg->max_udp_tproxy_socks);
    }

    /* Setup picoquic */
    uint8_t reset_seed[PICOQUIC_RESET_SECRET_SIZE];
    (void)h2_rand_bytes(reset_seed, sizeof(reset_seed));
    uint64_t now_us = h2_now_us();

    app.quic = picoquic_create(
        4, NULL, NULL, NULL, "h3", h2_picoquic_cb, &app,
        NULL, NULL, reset_seed, now_us, NULL, NULL, NULL, 0);
    if (!app.quic) {
        H2_LOG_ERR("picoquic_create failed");
        cleanup_app(&app);
        return 1;
    }

    /* Tight flow-control windows (2-4x BDP instead of 6/15 MiB!) */
    (void)picoquic_set_default_tp_value(app.quic, picoquic_tp_initial_max_stream_data_bidi_local,
                                        cfg->stream_window);
    (void)picoquic_set_default_tp_value(app.quic, picoquic_tp_initial_max_stream_data_bidi_remote,
                                        65536ULL);
    (void)picoquic_set_default_tp_value(app.quic, picoquic_tp_initial_max_stream_data_uni,
                                        65536ULL);
    (void)picoquic_set_default_tp_value(app.quic, picoquic_tp_initial_max_data,
                                        cfg->conn_window);
    (void)picoquic_set_default_tp_value(app.quic, picoquic_tp_initial_max_streams_bidi, 16ULL);
    (void)picoquic_set_default_tp_value(app.quic, picoquic_tp_initial_max_streams_uni, 16ULL);
    (void)picoquic_set_default_tp_value(app.quic, picoquic_tp_max_datagram_frame_size,
                                        cfg->max_dgram_payload);
    picoquic_set_max_data_control(app.quic, cfg->conn_window);
    picoquic_set_default_idle_timeout(app.quic, cfg->max_idle_ms);
    picoquic_set_default_handshake_timeout(app.quic, H2_AUTH_TIMEOUT_MS * 1000ULL);
    picoquic_set_default_padding(app.quic, 0, 0);
    if (cfg->disable_pmtud) {
        picoquic_set_mtu_max(app.quic, 1252U);
        picoquic_set_default_pmtud_policy(app.quic, picoquic_pmtud_blocked);
    } else {
        picoquic_set_mtu_max(app.quic, cfg->mtu);
        picoquic_set_default_pmtud_policy(app.quic, picoquic_pmtud_required);
    }
    if (cfg->pkt_train) {
        picoquic_set_packet_train_mode(app.quic, 1);
    }
    H2_LOG_INFO("config: mtu_max=%u (udp_cap=%u) max_dgram=%u so_buf=%u (rcv=%d snd=%d) "
                "stream_win=%u conn_win=%u batch=%u pkt_train=%d cc=%s cipher=%d dgram_q=%u",
                cfg->disable_pmtud ? 1252U : cfg->mtu,
                (cfg->disable_pmtud ? 1252U : cfg->mtu) -
                    (app.server_addr.ss_family == AF_INET6 ? 48U : 28U),
                cfg->max_dgram_payload, cfg->sock_buf_bytes, actual_rcvbuf, actual_sndbuf,
                cfg->stream_window, cfg->conn_window, cfg->batch_size,
                cfg->pkt_train ? 1 : 0, cfg->cc_algo, (int)cfg->cipher, H2_DGRAM_QUEUE_CAP);

    /* Cipher suite selection: default AES-128-GCM for hardware aes/pmull */
    int cipher_id = 0;
    if (cfg->cipher == H2_CIPHER_AES128_GCM) {
        cipher_id = PICOQUIC_AES_128_GCM_SHA256;
    } else if (cfg->cipher == H2_CIPHER_CHACHA20) {
        cipher_id = PICOQUIC_CHACHA20_POLY1305_SHA256;
    }
    if (cipher_id != 0 && picoquic_set_cipher_suite(app.quic, cipher_id) != 0) {
        H2_LOG_ERR("picoquic_set_cipher_suite(0x%04x) failed", cipher_id);
        cleanup_app(&app);
        return 1;
    }

    if (strcmp(cfg->cc_algo, "cubic") == 0) {
        picoquic_set_default_congestion_algorithm(app.quic, picoquic_cubic_algorithm);
    } else {
        picoquic_set_default_congestion_algorithm(app.quic, picoquic_bbr_algorithm);
    }

    /* Certificate verification (pinSHA256 > insecure > default CA store) */
    if (cfg->tls_has_pin || cfg->tls_insecure) {
        X509_STORE *empty = X509_STORE_new();
        if (!empty || ptls_openssl_init_verify_certificate(&app.verifier, empty) != 0) {
            if (empty) X509_STORE_free(empty);
            H2_LOG_ERR("init verify certificate failed");
            cleanup_app(&app);
            return 1;
        }
        X509_STORE_free(empty); /* init_verify_certificate took a ref */
        app.pin_override.super.cb = pin_override_cb;
        app.pin_override.cfg = cfg;
        app.verifier.override_callback = &app.pin_override.super;
        app.verifier_inited = true;
        picoquic_set_verify_certificate_callback(app.quic, &app.verifier.super, NULL);
    } else {
        if (ptls_openssl_init_verify_certificate(&app.verifier, NULL) != 0) {
            H2_LOG_ERR("init default CA verify certificate failed");
            cleanup_app(&app);
            return 1;
        }
        app.verifier_inited = true;
        picoquic_set_verify_certificate_callback(app.quic, &app.verifier.super, NULL);
    }

    app.last_sweep_ms = h2_now_ms();
    app.last_stats_ms = app.last_sweep_ms;
    (void)start_quic_connect(&app);
    quic_flush_tx(&app);

    struct epoll_event events[H2_MAX_EVENTS];
    while (!g_stop) {
        uint64_t loop_us = h2_now_us();
        int64_t delay_us = picoquic_get_next_wake_delay(app.quic, loop_us, 1000000LL);
        int timeout_ms;
        if (delay_us <= 0) {
            timeout_ms = 0;
        } else {
            int64_t ms = (delay_us + 999LL) / 1000LL;
            timeout_ms = (ms > 250) ? 250 : (int)ms;
        }

        int nev = epoll_wait(app.epoll_fd, events, H2_MAX_EVENTS, timeout_ms);
        bool quic_hit_cap = false;

        if (nev > 0) {
            for (int i = 0; i < nev; i++) {
                h2_epoll_tag_t *tag = (h2_epoll_tag_t *)events[i].data.ptr;
                uint32_t ev = events[i].events;

                switch (tag->kind) {
                case TAG_QUIC:
                    if (ev & EPOLLIN) {
                        quic_hit_cap = quic_read_rx(&app);
                    }
                    break;
                case TAG_SOCKS5_LISTEN:
                    accept_local_tcp(&app, app.socks5_fd, TAG_SOCKS5_LISTEN, -1);
                    break;
                case TAG_TCP_REDIR_LISTEN:
                    accept_local_tcp(&app, app.tcp_redir_fd, TAG_TCP_REDIR_LISTEN, -1);
                    break;
                case TAG_TCP_FWD_LISTEN:
                    accept_local_tcp(&app, app.tcp_fwd[tag->idx].fd, TAG_TCP_FWD_LISTEN, tag->idx);
                    break;
                case TAG_UDP_FWD_LISTEN:
                    read_udp_fwd(&app, tag->idx);
                    break;
                case TAG_UDP_TPROXY_LISTEN:
                    read_udp_tproxy(&app);
                    break;
                case TAG_TCP_CONN: {
                    h2_tcp_conn_t *c = (h2_tcp_conn_t *)tag;
                    if (c->dead) break;
                    if (ev & EPOLLOUT) tcp_on_local_out(c);
                    if (!c->dead && (ev & EPOLLIN)) tcp_on_local_in(c);
                    if (!c->dead && (ev & (EPOLLERR | EPOLLHUP))) {
                        tcp_conn_mark_dead(c, !(c->local_eof && c->quic_fin_recvd));
                    } else if (!c->dead && (ev & EPOLLRDHUP) && c->up_len == 0 && !c->local_eof) {
                        c->local_eof = true;
                        if (c->stream_open && c->cnx && !c->quic_fin_sent) {
                            (void)picoquic_mark_active_stream(c->cnx, c->stream_id, 1, c);
                        }
                        tcp_update_epoll(c);
                        tcp_check_done(c);
                    }
                    break;
                }
                }
            }
        }

        quic_flush_tx(&app);
        tcp_conn_reap_dead(&app);
        sweep_timers(&app, h2_now_ms());
        if (quic_hit_cap) {
            /* Fairly let next epoll_wait(0) drain local TCP + remaining QUIC packets */
            (void)quic_flush_tx(&app);
        }
    }

    H2_LOG_INFO("shutting down cleanly");
    cleanup_app(&app);
    return 0;
}
