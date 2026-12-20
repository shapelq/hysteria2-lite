#include "h2_common.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

int g_h2_verbose = 0;
static uint64_t g_prng_state = 0x9e3779b97f4a7c15ULL;

void h2_log_msg(int level, const char *fmt, ...) {
    if (level > g_h2_verbose && level > 0) {
        return;
    }
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    struct tm tm_buf;
    gmtime_r(&ts.tv_sec, &tm_buf);
    const char *tag = (level == 0) ? "ERR" : (level == 1 ? "INF" : "DBG");
    fprintf(stderr, "%02d:%02d:%02d.%03ld [%s] ",
            tm_buf.tm_hour, tm_buf.tm_min, tm_buf.tm_sec,
            ts.tv_nsec / 1000000L, tag);
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
}

uint64_t h2_now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)(ts.tv_nsec / 1000L);
}

uint64_t h2_now_ms(void) {
    return h2_now_us() / 1000ULL;
}

int h2_rand_bytes(uint8_t *buf, size_t len) {
    size_t off = 0;
#ifdef SYS_getrandom
    while (off < len) {
        long r = syscall(SYS_getrandom, buf + off, len - off, 0);
        if (r > 0) {
            off += (size_t)r;
            continue;
        }
        if (r < 0 && errno == EINTR) {
            continue;
        }
        break;
    }
    if (off == len) {
        return 0;
    }
#endif
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    while (off < len) {
        ssize_t n = read(fd, buf + off, len - off);
        if (n > 0) {
            off += (size_t)n;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            close(fd);
            return -1;
        }
    }
    close(fd);
    return 0;
}

void h2_rand_seed(void) {
    uint64_t s = 0;
    if (h2_rand_bytes((uint8_t *)&s, sizeof(s)) == 0 && s != 0) {
        g_prng_state = s;
    } else {
        g_prng_state ^= h2_now_us() ^ ((uint64_t)getpid() << 32);
        if (g_prng_state == 0) {
            g_prng_state = 0x9e3779b97f4a7c15ULL;
        }
    }
}

uint32_t h2_rand_u32(void) {
    /* xorshift64* */
    uint64_t x = g_prng_state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_prng_state = x;
    return (uint32_t)((x * 0x2545f4914f6cdd1dULL) >> 32);
}

void h2_rand_alnum(char *buf, size_t len) {
    static const char chars[] =
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    for (size_t i = 0; i < len; i++) {
        buf[i] = chars[h2_rand_u32() % 62U];
    }
}

size_t h2_varint_len(uint64_t v) {
    if (v <= 63ULL) return 1;
    if (v <= 16383ULL) return 2;
    if (v <= 1073741823ULL) return 4;
    if (v <= 4611686018427387903ULL) return 8;
    return 0;
}

size_t h2_varint_encode(uint8_t *dst, size_t cap, uint64_t v) {
    if (v <= 63ULL) {
        if (cap < 1) return 0;
        dst[0] = (uint8_t)v;
        return 1;
    }
    if (v <= 16383ULL) {
        if (cap < 2) return 0;
        dst[0] = (uint8_t)((v >> 8) | 0x40U);
        dst[1] = (uint8_t)(v & 0xffU);
        return 2;
    }
    if (v <= 1073741823ULL) {
        if (cap < 4) return 0;
        dst[0] = (uint8_t)((v >> 24) | 0x80U);
        dst[1] = (uint8_t)((v >> 16) & 0xffU);
        dst[2] = (uint8_t)((v >> 8) & 0xffU);
        dst[3] = (uint8_t)(v & 0xffU);
        return 4;
    }
    if (v <= 4611686018427387903ULL) {
        if (cap < 8) return 0;
        dst[0] = (uint8_t)((v >> 56) | 0xc0U);
        dst[1] = (uint8_t)((v >> 48) & 0xffU);
        dst[2] = (uint8_t)((v >> 40) & 0xffU);
        dst[3] = (uint8_t)((v >> 32) & 0xffU);
        dst[4] = (uint8_t)((v >> 24) & 0xffU);
        dst[5] = (uint8_t)((v >> 16) & 0xffU);
        dst[6] = (uint8_t)((v >> 8) & 0xffU);
        dst[7] = (uint8_t)(v & 0xffU);
        return 8;
    }
    return 0;
}

int h2_varint_decode(const uint8_t *src, size_t len, uint64_t *out) {
    if (len == 0) return 0;
    uint8_t prefix = src[0] >> 6;
    size_t n = 1U << prefix;
    if (len < n) return 0;
    uint64_t v = src[0] & 0x3fU;
    for (size_t i = 1; i < n; i++) {
        v = (v << 8) | src[i];
    }
    *out = v;
    return (int)n;
}

int h2_parse_hostport(const char *s, char *host, size_t host_cap, uint16_t *port) {
    if (!s || !*s || host_cap == 0) return -1;
    const char *colon = NULL;
    const char *hstart = s;
    size_t hlen = 0;

    if (s[0] == '[') {
        const char *rb = strchr(s + 1, ']');
        if (!rb || rb[1] != ':') return -1;
        hstart = s + 1;
        hlen = (size_t)(rb - hstart);
        colon = rb + 1;
    } else {
        colon = strrchr(s, ':');
        if (!colon) return -1;
        /* Reject unbracketed IPv6 */
        if (strchr(s, ':') != colon) return -1;
        hlen = (size_t)(colon - s);
    }

    if (hlen == 0 || hlen >= host_cap) return -1;
    const char *pstr = colon + 1;
    if (!*pstr) return -1;
    char *end = NULL;
    unsigned long p = strtoul(pstr, &end, 10);
    if (!end || *end != '\0' || p == 0 || p > 65535UL) return -1;

    memcpy(host, hstart, hlen);
    host[hlen] = '\0';
    *port = (uint16_t)p;
    return 0;
}

int h2_parse_ip_port(const char *s, struct sockaddr_storage *ss, socklen_t *slen) {
    char host[256];
    uint16_t port = 0;
    if (h2_parse_hostport(s, host, sizeof(host), &port) != 0) return -1;
    memset(ss, 0, sizeof(*ss));

    struct in_addr a4;
    if (inet_pton(AF_INET, host, &a4) == 1) {
        struct sockaddr_in *s4 = (struct sockaddr_in *)ss;
        s4->sin_family = AF_INET;
        s4->sin_port = htons(port);
        s4->sin_addr = a4;
        if (slen) *slen = sizeof(*s4);
        return 0;
    }
    struct in6_addr a6;
    if (inet_pton(AF_INET6, host, &a6) == 1) {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)ss;
        s6->sin6_family = AF_INET6;
        s6->sin6_port = htons(port);
        s6->sin6_addr = a6;
        if (slen) *slen = sizeof(*s6);
        return 0;
    }
    return -1;
}

int h2_format_sockaddr(const struct sockaddr *sa, char *out, size_t cap) {
    char ip[INET6_ADDRSTRLEN];
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *s4 = (const struct sockaddr_in *)sa;
        if (!inet_ntop(AF_INET, &s4->sin_addr, ip, sizeof(ip))) return -1;
        int n = snprintf(out, cap, "%s:%u", ip, (unsigned)ntohs(s4->sin_port));
        return (n > 0 && (size_t)n < cap) ? n : -1;
    }
    if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)sa;
        if (!inet_ntop(AF_INET6, &s6->sin6_addr, ip, sizeof(ip))) return -1;
        int n = snprintf(out, cap, "[%s]:%u", ip, (unsigned)ntohs(s6->sin6_port));
        return (n > 0 && (size_t)n < cap) ? n : -1;
    }
    return -1;
}

int h2_resolve_hostport(const char *host, uint16_t port, int socktype,
                        struct sockaddr_storage *ss, socklen_t *slen) {
    memset(ss, 0, sizeof(*ss));
    struct in_addr a4;
    if (inet_pton(AF_INET, host, &a4) == 1) {
        struct sockaddr_in *s4 = (struct sockaddr_in *)ss;
        s4->sin_family = AF_INET;
        s4->sin_port = htons(port);
        s4->sin_addr = a4;
        if (slen) *slen = sizeof(*s4);
        return 0;
    }
    struct in6_addr a6;
    if (inet_pton(AF_INET6, host, &a6) == 1) {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)ss;
        s6->sin6_family = AF_INET6;
        s6->sin6_port = htons(port);
        s6->sin6_addr = a6;
        if (slen) *slen = sizeof(*s6);
        return 0;
    }

    char pbuf[16];
    snprintf(pbuf, sizeof(pbuf), "%u", (unsigned)port);
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_socktype = socktype;
    hints.ai_family = AF_UNSPEC;
    struct addrinfo *res = NULL;
    int rc = getaddrinfo(host, pbuf, &hints, &res);
    if (rc != 0 || !res) {
        H2_LOG_ERR("resolve %s:%u failed: %s", host, (unsigned)port, gai_strerror(rc));
        return -1;
    }
    /* Prefer IPv4 */
    struct addrinfo *chosen = res;
    for (struct addrinfo *it = res; it; it = it->ai_next) {
        if (it->ai_family == AF_INET) {
            chosen = it;
            break;
        }
    }
    memcpy(ss, chosen->ai_addr, chosen->ai_addrlen);
    if (slen) *slen = chosen->ai_addrlen;
    freeaddrinfo(res);
    return 0;
}

int h2_set_nonblock_cloexec(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return -1;
    if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) return -1;
    int fdflags = fcntl(fd, F_GETFD, 0);
    if (fdflags >= 0) {
        (void)fcntl(fd, F_SETFD, fdflags | FD_CLOEXEC);
    }
    return 0;
}

int h2_parse_duration_ms(const char *s, uint32_t *out_ms) {
    if (!s || !*s) return -1;
    char *end = NULL;
    unsigned long val = strtoul(s, &end, 10);
    if (!end || end == s) return -1;
    while (*end == ' ' || *end == '\t') end++;
    if (*end == '\0' || strcmp(end, "s") == 0) {
        *out_ms = (uint32_t)(val * 1000UL);
        return 0;
    }
    if (strcmp(end, "ms") == 0) {
        *out_ms = (uint32_t)val;
        return 0;
    }
    if (strcmp(end, "m") == 0) {
        *out_ms = (uint32_t)(val * 60000UL);
        return 0;
    }
    if (strcmp(end, "h") == 0) {
        *out_ms = (uint32_t)(val * 3600000UL);
        return 0;
    }
    return -1;
}

int h2_strncasecmp_eq(const char *a, size_t alen, const char *lit) {
    size_t llen = strlen(lit);
    if (alen != llen) return 0;
    for (size_t i = 0; i < alen; i++) {
        if (tolower((unsigned char)a[i]) != tolower((unsigned char)lit[i])) {
            return 0;
        }
    }
    return 1;
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int h2_parse_sha256_pin(const char *s, uint8_t out[32]) {
    if (!s || !*s) return -1;
    int nibbles = 0;
    int high = -1;
    for (const char *p = s; *p; p++) {
        if (*p == ':' || *p == ' ' || *p == '\t' || *p == '-') {
            continue;
        }
        int v = hex_nibble(*p);
        if (v < 0) return -1;
        if (nibbles >= 64) return -1;
        if (high < 0) {
            high = v;
        } else {
            out[nibbles / 2] = (uint8_t)((high << 4) | v);
            high = -1;
        }
        nibbles++;
    }
    return (nibbles == 64 && high < 0) ? 0 : -1;
}
