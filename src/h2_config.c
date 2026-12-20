#include "h2_config.h"
#include "h2_common.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void h2_config_init(h2_config_t *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->udp_tproxy_timeout_ms = 60000U;
    cfg->stream_window = 524288U;       /* 512 KiB (2x BDP at 50Mbps/39ms) */
    cfg->conn_window = 1572864U;        /* 1.5 MiB */
    cfg->max_idle_ms = 30000U;
    cfg->keepalive_ms = 10000U;
    cfg->udp_timeout_ms = 60000U;
    cfg->max_udp_sessions = 256U;
    cfg->max_tcp_conns = 96U;
    cfg->sock_buf_bytes = 2097152U;     /* 2 MiB (clamped by kernel rmem_max/wmem_max) */
    cfg->batch_size = 16U;
    cfg->stream_hi_water = 65536U;      /* 64 KiB */
    cfg->stream_lo_water = 32768U;      /* 32 KiB */
    cfg->max_dgram_payload = 1380U;
    cfg->mtu = 1464U;
    cfg->cipher = H2_CIPHER_AES128_GCM;
    cfg->pin_cpu = -1;
    cfg->verbose = 0;
    cfg->stats_interval_sec = 0;
    cfg->fast_open = false;
    strncpy(cfg->cc_algo, "bbr", sizeof(cfg->cc_algo) - 1);
    cfg->use_gso = false;
    cfg->disable_pmtud = false;
    cfg->pkt_train = false;
    cfg->max_udp_tproxy_socks = 32U;
}

static char *trim_ws(char *s) {
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') s++;
    size_t len = strlen(s);
    while (len > 0 && (s[len - 1] == ' ' || s[len - 1] == '\t' ||
                       s[len - 1] == '\r' || s[len - 1] == '\n')) {
        s[--len] = '\0';
    }
    return s;
}

/* Strip inline # comment when not inside quotes */
static void strip_comment(char *s) {
    char quote = 0;
    for (char *p = s; *p; p++) {
        if (quote) {
            if (*p == '\\' && quote == '"' && p[1]) {
                p++;
                continue;
            }
            if (*p == quote) {
                quote = 0;
            }
            continue;
        }
        if (*p == '\'' || *p == '"') {
            quote = *p;
        } else if (*p == '#') {
            /* Only treat # as comment if at start or preceded by whitespace */
            if (p == s || p[-1] == ' ' || p[-1] == '\t') {
                *p = '\0';
                break;
            }
        }
    }
}

static void unquote_inplace(char *s) {
    size_t len = strlen(s);
    if (len >= 2 && ((s[0] == '"' && s[len - 1] == '"') ||
                     (s[0] == '\'' && s[len - 1] == '\''))) {
        char q = s[0];
        size_t out = 0;
        for (size_t i = 1; i + 1 < len; i++) {
            if (q == '"' && s[i] == '\\' && i + 2 < len) {
                i++;
                switch (s[i]) {
                case 'n': s[out++] = '\n'; break;
                case 'r': s[out++] = '\r'; break;
                case 't': s[out++] = '\t'; break;
                default:  s[out++] = s[i]; break;
                }
            } else if (q == '\'' && s[i] == '\'' && s[i + 1] == '\'') {
                s[out++] = '\'';
                i++;
            } else {
                s[out++] = s[i];
            }
        }
        s[out] = '\0';
    }
}

static void copy_str(char *dst, size_t cap, const char *src) {
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static int parse_bool(const char *v, bool *out) {
    if (strcasecmp(v, "true") == 0 || strcasecmp(v, "yes") == 0 || strcmp(v, "1") == 0) {
        *out = true;
        return 0;
    }
    if (strcasecmp(v, "false") == 0 || strcasecmp(v, "no") == 0 || strcmp(v, "0") == 0) {
        *out = false;
        return 0;
    }
    return -1;
}

typedef enum {
    SEC_ROOT = 0,
    SEC_TLS,
    SEC_SOCKS5,
    SEC_UDP_FWD,
    SEC_TCP_FWD,
    SEC_TCP_REDIR,
    SEC_UDP_TPROXY,
    SEC_OTHER
} yaml_sec_t;

int h2_config_load_yaml(h2_config_t *cfg, const char *path) {
    FILE *fp = fopen(path, "r");
    if (!fp) {
        H2_LOG_ERR("cannot open config %s: %s", path, strerror(errno));
        return -1;
    }

    char line[1024];
    yaml_sec_t sec = SEC_ROOT;
    int lineno = 0;

    while (fgets(line, sizeof(line), fp)) {
        lineno++;
        strip_comment(line);

        int indent = 0;
        char *p = line;
        while (*p == ' ') {
            indent++;
            p++;
        }
        if (*p == '\t') {
            while (*p == ' ' || *p == '\t') {
                indent += (*p == '\t') ? 2 : 1;
                p++;
            }
        }
        p = trim_ws(p);
        if (*p == '\0') continue;

        /* List item under udpForwarding / tcpForwarding */
        bool is_list_item = false;
        if (p[0] == '-' && (p[1] == ' ' || p[1] == '\t')) {
            is_list_item = true;
            p = trim_ws(p + 1);
            if (*p == '\0') continue;
            if (sec == SEC_UDP_FWD && cfg->udp_forward_count < H2_MAX_FORWARDS) {
                cfg->udp_forward_count++;
            } else if (sec == SEC_TCP_FWD && cfg->tcp_forward_count < H2_MAX_FORWARDS) {
                cfg->tcp_forward_count++;
            }
        }

        if (indent == 0 && !is_list_item) {
            sec = SEC_ROOT;
        }

        char *colon = strchr(p, ':');
        if (!colon) {
            continue;
        }
        *colon = '\0';
        char *key = trim_ws(p);
        char *val = trim_ws(colon + 1);
        unquote_inplace(key);
        unquote_inplace(val);

        if (sec == SEC_ROOT && !is_list_item) {
            if (strcmp(key, "server") == 0) {
                copy_str(cfg->server, sizeof(cfg->server), val);
            } else if (strcmp(key, "auth") == 0) {
                copy_str(cfg->auth, sizeof(cfg->auth), val);
            } else if (strcmp(key, "fastOpen") == 0) {
                (void)parse_bool(val, &cfg->fast_open);
            } else if (strcmp(key, "tls") == 0 && *val == '\0') {
                sec = SEC_TLS;
            } else if (strcmp(key, "socks5") == 0 && *val == '\0') {
                sec = SEC_SOCKS5;
            } else if (strcmp(key, "udpForwarding") == 0 && *val == '\0') {
                sec = SEC_UDP_FWD;
            } else if (strcmp(key, "tcpForwarding") == 0 && *val == '\0') {
                sec = SEC_TCP_FWD;
            } else if (strcmp(key, "tcpRedirect") == 0 && *val == '\0') {
                sec = SEC_TCP_REDIR;
            } else if (strcmp(key, "udpTProxy") == 0 && *val == '\0') {
                sec = SEC_UDP_TPROXY;
            } else if (*val == '\0') {
                sec = SEC_OTHER;
            } else {
                H2_LOG_DBG("config line %d: ignoring root key '%s'", lineno, key);
            }
            continue;
        }

        switch (sec) {
        case SEC_TLS:
            if (strcmp(key, "sni") == 0) {
                copy_str(cfg->tls_sni, sizeof(cfg->tls_sni), val);
            } else if (strcmp(key, "insecure") == 0) {
                if (parse_bool(val, &cfg->tls_insecure) != 0) {
                    H2_LOG_ERR("config line %d: invalid tls.insecure '%s'", lineno, val);
                    fclose(fp);
                    return -1;
                }
            } else if (strcmp(key, "pinSHA256") == 0) {
                if (*val) {
                    if (h2_parse_sha256_pin(val, cfg->tls_pin_sha256) != 0) {
                        H2_LOG_ERR("config line %d: invalid tls.pinSHA256", lineno);
                        fclose(fp);
                        return -1;
                    }
                    cfg->tls_has_pin = true;
                }
            }
            break;

        case SEC_SOCKS5:
            if (strcmp(key, "listen") == 0 && *val) {
                copy_str(cfg->socks5_listen, sizeof(cfg->socks5_listen), val);
                cfg->has_socks5 = true;
            }
            break;

        case SEC_UDP_FWD:
            if (cfg->udp_forward_count > 0) {
                h2_forward_rule_t *r = &cfg->udp_forwards[cfg->udp_forward_count - 1];
                if (strcmp(key, "listen") == 0) {
                    copy_str(r->listen, sizeof(r->listen), val);
                } else if (strcmp(key, "remote") == 0) {
                    copy_str(r->remote, sizeof(r->remote), val);
                }
            }
            break;

        case SEC_TCP_FWD:
            if (cfg->tcp_forward_count > 0) {
                h2_forward_rule_t *r = &cfg->tcp_forwards[cfg->tcp_forward_count - 1];
                if (strcmp(key, "listen") == 0) {
                    copy_str(r->listen, sizeof(r->listen), val);
                } else if (strcmp(key, "remote") == 0) {
                    copy_str(r->remote, sizeof(r->remote), val);
                }
            }
            break;

        case SEC_TCP_REDIR:
            if (strcmp(key, "listen") == 0 && *val) {
                copy_str(cfg->tcp_redirect_listen, sizeof(cfg->tcp_redirect_listen), val);
                cfg->has_tcp_redirect = true;
            }
            break;

        case SEC_UDP_TPROXY:
            if (strcmp(key, "listen") == 0 && *val) {
                copy_str(cfg->udp_tproxy_listen, sizeof(cfg->udp_tproxy_listen), val);
                cfg->has_udp_tproxy = true;
            } else if (strcmp(key, "timeout") == 0 && *val) {
                uint32_t ms = 0;
                if (h2_parse_duration_ms(val, &ms) != 0 || ms == 0) {
                    H2_LOG_ERR("config line %d: invalid udpTProxy.timeout '%s'", lineno, val);
                    fclose(fp);
                    return -1;
                }
                cfg->udp_tproxy_timeout_ms = ms;
                cfg->udp_timeout_ms = ms;
            }
            break;

        default:
            break;
        }
    }

    fclose(fp);
    return h2_config_validate(cfg);
}

int h2_config_validate(const h2_config_t *cfg) {
    char host[256];
    uint16_t port = 0;
    if (h2_parse_hostport(cfg->server, host, sizeof(host), &port) != 0) {
        H2_LOG_ERR("config: invalid server '%s'", cfg->server);
        return -1;
    }
    if (!cfg->auth[0]) {
        H2_LOG_ERR("config: missing auth");
        return -1;
    }
    for (int i = 0; i < cfg->udp_forward_count; i++) {
        if (!cfg->udp_forwards[i].listen[0] || !cfg->udp_forwards[i].remote[0]) {
            H2_LOG_ERR("config: incomplete udpForwarding[%d]", i);
            return -1;
        }
    }
    for (int i = 0; i < cfg->tcp_forward_count; i++) {
        if (!cfg->tcp_forwards[i].listen[0] || !cfg->tcp_forwards[i].remote[0]) {
            H2_LOG_ERR("config: incomplete tcpForwarding[%d]", i);
            return -1;
        }
    }
    if (cfg->has_socks5 && h2_parse_hostport(cfg->socks5_listen, host, sizeof(host), &port) != 0) {
        H2_LOG_ERR("config: invalid socks5.listen '%s'", cfg->socks5_listen);
        return -1;
    }
    if (cfg->has_tcp_redirect && h2_parse_hostport(cfg->tcp_redirect_listen, host, sizeof(host), &port) != 0) {
        H2_LOG_ERR("config: invalid tcpRedirect.listen '%s'", cfg->tcp_redirect_listen);
        return -1;
    }
    if (cfg->has_udp_tproxy && h2_parse_hostport(cfg->udp_tproxy_listen, host, sizeof(host), &port) != 0) {
        H2_LOG_ERR("config: invalid udpTProxy.listen '%s'", cfg->udp_tproxy_listen);
        return -1;
    }
    if (cfg->batch_size == 0 || cfg->batch_size > 32) {
        H2_LOG_ERR("config: batch_size must be 1..32");
        return -1;
    }
    if (cfg->mtu < 1200U || cfg->mtu > 1492U) {
        H2_LOG_ERR("config: mtu must be 1200..1492");
        return -1;
    }
    if (cfg->max_dgram_payload < 512U || cfg->max_dgram_payload > 1420U) {
        H2_LOG_ERR("config: max_dgram must be 512..1420");
        return -1;
    }
    return 0;
}
