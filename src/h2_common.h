#ifndef H2_COMMON_H
#define H2_COMMON_H

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#ifndef _WIN32
#include <sys/socket.h>
#include <netinet/in.h>
#endif

extern int g_h2_verbose;

void h2_log_msg(int level, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

#define H2_LOG_ERR(...)  h2_log_msg(0, __VA_ARGS__)
#define H2_LOG_INFO(...) h2_log_msg(1, __VA_ARGS__)
#define H2_LOG_DBG(...)  do { if (g_h2_verbose >= 2) h2_log_msg(2, __VA_ARGS__); } while (0)

uint64_t h2_now_us(void);
uint64_t h2_now_ms(void);

int h2_rand_bytes(uint8_t *buf, size_t len);
void h2_rand_seed(void);
uint32_t h2_rand_u32(void);
void h2_rand_alnum(char *buf, size_t len);

/* QUIC RFC 9000 variable-length integer encoding/decoding */
size_t h2_varint_len(uint64_t v);
size_t h2_varint_encode(uint8_t *dst, size_t cap, uint64_t v);
/* Returns bytes consumed (>0), 0 if incomplete, -1 if error */
int h2_varint_decode(const uint8_t *src, size_t len, uint64_t *out);

#ifndef _WIN32
/* Address helpers */
int h2_parse_hostport(const char *s, char *host, size_t host_cap, uint16_t *port);
int h2_parse_ip_port(const char *s, struct sockaddr_storage *ss, socklen_t *slen);
int h2_format_sockaddr(const struct sockaddr *sa, char *out, size_t cap);
int h2_resolve_hostport(const char *host, uint16_t port, int socktype,
                        struct sockaddr_storage *ss, socklen_t *slen);
int h2_set_nonblock_cloexec(int fd);
int h2_parse_duration_ms(const char *s, uint32_t *out_ms);
#endif

/* Case-insensitive ASCII compare */
int h2_strncasecmp_eq(const char *a, size_t alen, const char *lit);

/* Parse 32-byte SHA-256 pin in hex or colon-hex format */
int h2_parse_sha256_pin(const char *s, uint8_t out[32]);

#endif
