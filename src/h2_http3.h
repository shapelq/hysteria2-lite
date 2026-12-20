#ifndef H2_HTTP3_H
#define H2_HTTP3_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define H2_H3_STREAM_CONTROL  0x00ULL
#define H2_H3_FRAME_DATA      0x00ULL
#define H2_H3_FRAME_HEADERS   0x01ULL
#define H2_H3_FRAME_SETTINGS  0x04ULL

#define H2_AUTH_STATUS_OK     233
#define H2_H3_MAX_HDR_FRAME   8192U

typedef struct {
    bool done;
    bool err;
    int status;
    bool udp_enabled;
    bool cc_rx_auto;
    uint64_t cc_rx;

    /* Streaming H3 frame parser state */
    int state; /* 0=ftype, 1=flen, 2=payload */
    uint8_t vbuf[8];
    uint8_t vlen;
    uint64_t frame_type;
    uint64_t frame_rem;
    size_t hdr_len;
    uint8_t hdr_buf[H2_H3_MAX_HDR_FRAME];
} h2_h3_auth_parser_t;

/* Build client HTTP/3 control stream bytes: stream type 0x00 + empty SETTINGS frame. */
int h2_h3_build_control_stream(uint8_t *out, size_t cap);

/* Build HTTP/3 HEADERS frame for Hysteria 2 POST https://hysteria/auth request. */
int h2_h3_build_auth_request(const char *auth, uint64_t cc_rx, uint8_t *out, size_t cap);

/* Streaming parser for HTTP/3 auth response on the auth bidi stream. */
void h2_h3_auth_parser_init(h2_h3_auth_parser_t *p);
/* Returns: 0 = need more, 1 = headers decoded (check p->status), -1 = error */
int h2_h3_auth_parser_feed(h2_h3_auth_parser_t *p, const uint8_t *data, size_t len);

#endif
