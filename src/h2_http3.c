#include "h2_http3.h"
#include "h2_common.h"
#include "h2_huffman_table.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Encode RFC 7541 prefix integer into dst; returns bytes written or 0 on overflow. */
static size_t qpack_enc_int(uint8_t *dst, size_t cap, int prefix_bits, uint8_t high_bits, uint64_t val) {
    if (cap == 0) return 0;
    uint64_t max_prefix = (1ULL << prefix_bits) - 1ULL;
    if (val < max_prefix) {
        dst[0] = (uint8_t)(high_bits | (uint8_t)val);
        return 1;
    }
    dst[0] = (uint8_t)(high_bits | (uint8_t)max_prefix);
    val -= max_prefix;
    size_t off = 1;
    while (val >= 128ULL) {
        if (off >= cap) return 0;
        dst[off++] = (uint8_t)((val & 0x7fULL) | 0x80ULL);
        val >>= 7;
    }
    if (off >= cap) return 0;
    dst[off++] = (uint8_t)val;
    return off;
}

static size_t qpack_enc_str_plain(uint8_t *dst, size_t cap, const char *s, size_t slen) {
    size_t n = qpack_enc_int(dst, cap, 7, 0x00, slen);
    if (n == 0 || n + slen > cap) return 0;
    memcpy(dst + n, s, slen);
    return n + slen;
}

static size_t qpack_enc_lit_name_ref(uint8_t *dst, size_t cap, uint64_t static_idx,
                                     const char *val, size_t vlen) {
    /* 01 N=0 T=1 NameIndex(4+) */
    size_t n = qpack_enc_int(dst, cap, 4, 0x50, static_idx);
    if (n == 0) return 0;
    size_t m = qpack_enc_str_plain(dst + n, cap - n, val, vlen);
    return m ? (n + m) : 0;
}

static size_t qpack_enc_lit_literal(uint8_t *dst, size_t cap,
                                    const char *name, size_t nlen,
                                    const char *val, size_t vlen) {
    /* 001 N=0 H=0 NameLen(3+) */
    size_t n = qpack_enc_int(dst, cap, 3, 0x20, nlen);
    if (n == 0 || n + nlen > cap) return 0;
    memcpy(dst + n, name, nlen);
    n += nlen;
    size_t m = qpack_enc_str_plain(dst + n, cap - n, val, vlen);
    return m ? (n + m) : 0;
}

int h2_h3_build_control_stream(uint8_t *out, size_t cap) {
    /* Stream type 0x00 + SETTINGS frame (type 0x04, len 0x00) */
    if (cap < 3) return -1;
    out[0] = 0x00; /* control stream */
    out[1] = 0x04; /* SETTINGS */
    out[2] = 0x00; /* length 0 (default QPACK max table capacity = 0) */
    return 3;
}

int h2_h3_build_auth_request(const char *auth, uint64_t cc_rx, uint8_t *out, size_t cap) {
    uint8_t qbuf[4096];
    size_t q = 0;

    /* Required Insert Count = 0, Delta Base = 0 */
    qbuf[q++] = 0x00;
    qbuf[q++] = 0x00;

    /* :method: POST (static table index 20) */
    qbuf[q++] = (uint8_t)(0xc0U | 20U);
    /* :scheme: https (static table index 23) */
    qbuf[q++] = (uint8_t)(0xc0U | 23U);

    size_t n;
    /* :authority: hysteria (static name index 0) */
    n = qpack_enc_lit_name_ref(qbuf + q, sizeof(qbuf) - q, 0, "hysteria", 8);
    if (!n) return -1;
    q += n;

    /* :path: /auth (static name index 1) */
    n = qpack_enc_lit_name_ref(qbuf + q, sizeof(qbuf) - q, 1, "/auth", 5);
    if (!n) return -1;
    q += n;

    /* hysteria-auth: <auth> */
    n = qpack_enc_lit_literal(qbuf + q, sizeof(qbuf) - q,
                              "hysteria-auth", 13, auth, strlen(auth));
    if (!n) return -1;
    q += n;

    /* hysteria-cc-rx: <cc_rx> */
    char rxbuf[32];
    int rxlen = snprintf(rxbuf, sizeof(rxbuf), "%llu", (unsigned long long)cc_rx);
    if (rxlen <= 0 || (size_t)rxlen >= sizeof(rxbuf)) return -1;
    n = qpack_enc_lit_literal(qbuf + q, sizeof(qbuf) - q,
                              "hysteria-cc-rx", 14, rxbuf, (size_t)rxlen);
    if (!n) return -1;
    q += n;

    /* hysteria-padding: random [256, 512) alnum */
    char pad[512];
    size_t pad_len = 256U + (h2_rand_u32() % 256U);
    h2_rand_alnum(pad, pad_len);
    n = qpack_enc_lit_literal(qbuf + q, sizeof(qbuf) - q,
                              "hysteria-padding", 16, pad, pad_len);
    if (!n) return -1;
    q += n;

    size_t total = h2_varint_len(H2_H3_FRAME_HEADERS) + h2_varint_len(q) + q;
    if (total > cap) return -1;

    size_t off = 0;
    off += h2_varint_encode(out + off, cap - off, H2_H3_FRAME_HEADERS);
    off += h2_varint_encode(out + off, cap - off, q);
    memcpy(out + off, qbuf, q);
    off += q;
    return (int)off;
}

/* Decode RFC 7541 prefix integer starting at src[*pos] */
static int qpack_dec_int(const uint8_t *src, size_t len, size_t *pos, int prefix_bits, uint64_t *out) {
    if (*pos >= len) return -1;
    uint64_t mask = (1ULL << prefix_bits) - 1ULL;
    uint64_t val = src[(*pos)++] & mask;
    if (val < mask) {
        *out = val;
        return 0;
    }
    int shift = 0;
    while (*pos < len) {
        uint8_t b = src[(*pos)++];
        if (shift > 56) return -1;
        val += ((uint64_t)(b & 0x7fU)) << shift;
        if ((b & 0x80U) == 0) {
            *out = val;
            return 0;
        }
        shift += 7;
    }
    return -1;
}

/* Decode RFC 7541 canonical Huffman string (exact match against h2_huff_codes/lens). */
static int huff_decode(const uint8_t *src, size_t slen, char *out, size_t cap, size_t *out_len) {
    uint64_t acc = 0;
    int bits = 0;
    size_t si = 0;
    size_t di = 0;

    while (si < slen || bits >= 5) {
        while (bits < 32 && si < slen) {
            acc = (acc << 8) | src[si++];
            bits += 8;
        }
        if (bits == 0) break;

        int matched = -1;
        int mlen = 0;
        /* Match shortest prefix code (RFC 7541 codes are 5..30 bits). */
        for (int sym = 0; sym < 256; sym++) {
            int clen = h2_huff_lens[sym];
            if (clen <= bits) {
                uint32_t top = (uint32_t)(acc >> (bits - clen)) & ((1U << clen) - 1U);
                if (top == h2_huff_codes[sym]) {
                    matched = sym;
                    mlen = clen;
                    break;
                }
            }
        }
        if (matched < 0) {
            /* Must be EOS padding: remaining bits <= 7 and all 1s */
            if (si == slen && bits <= 7) {
                uint64_t mask = (1ULL << bits) - 1ULL;
                if ((acc & mask) == mask) {
                    bits = 0;
                    break;
                }
            }
            return -1;
        }
        if (di + 1 >= cap) return -1;
        out[di++] = (char)matched;
        bits -= mlen;
        if (bits > 0) {
            acc &= (1ULL << bits) - 1ULL;
        } else {
            acc = 0;
        }
    }

    if (bits > 0) {
        if (bits > 7) return -1;
        uint64_t mask = (1ULL << bits) - 1ULL;
        if ((acc & mask) != mask) return -1;
    }
    out[di] = '\0';
    *out_len = di;
    return 0;
}

static int qpack_dec_str(const uint8_t *src, size_t len, size_t *pos,
                         int prefix_bits, uint8_t huff_bit_mask,
                         char *out, size_t cap, size_t *out_len) {
    if (*pos >= len) return -1;
    bool is_huff = (src[*pos] & huff_bit_mask) != 0;
    uint64_t slen = 0;
    if (qpack_dec_int(src, len, pos, prefix_bits, &slen) != 0) return -1;
    if (*pos + slen > len) return -1;

    if (!is_huff) {
        if (slen + 1 > cap) {
            /* Skip long irrelevant values like large Hysteria-Padding safely */
            *pos += (size_t)slen;
            out[0] = '\0';
            *out_len = 0;
            return 0;
        }
        memcpy(out, src + *pos, (size_t)slen);
        out[slen] = '\0';
        *out_len = (size_t)slen;
        *pos += (size_t)slen;
        return 0;
    }

    if (slen > 2048 && cap < 2048) {
        /* Skip giant Huffman padding if caller doesn't need it */
        *pos += (size_t)slen;
        out[0] = '\0';
        *out_len = 0;
        return 0;
    }
    int rc = huff_decode(src + *pos, (size_t)slen, out, cap, out_len);
    *pos += (size_t)slen;
    return rc;
}

static void record_header(h2_h3_auth_parser_t *p, const char *name, size_t nlen,
                          const char *val, size_t vlen) {
    if (h2_strncasecmp_eq(name, nlen, ":status")) {
        char tmp[16];
        size_t c = (vlen < sizeof(tmp) - 1) ? vlen : sizeof(tmp) - 1;
        memcpy(tmp, val, c);
        tmp[c] = '\0';
        p->status = atoi(tmp);
    } else if (h2_strncasecmp_eq(name, nlen, "hysteria-udp")) {
        if (h2_strncasecmp_eq(val, vlen, "true") || h2_strncasecmp_eq(val, vlen, "1")) {
            p->udp_enabled = true;
        } else {
            p->udp_enabled = false;
        }
    } else if (h2_strncasecmp_eq(name, nlen, "hysteria-cc-rx")) {
        if (h2_strncasecmp_eq(val, vlen, "auto")) {
            p->cc_rx_auto = true;
            p->cc_rx = 0;
        } else {
            char tmp[32];
            size_t c = (vlen < sizeof(tmp) - 1) ? vlen : sizeof(tmp) - 1;
            memcpy(tmp, val, c);
            tmp[c] = '\0';
            p->cc_rx_auto = false;
            p->cc_rx = strtoull(tmp, NULL, 10);
        }
    }
}

/* Subset of RFC 9204 static table needed for status codes & name lookup */
static int qpack_static_lookup(uint64_t idx, const char **name, const char **val) {
    *val = "";
    switch (idx) {
    case 24: *name = ":status"; *val = "103"; return 0;
    case 25: *name = ":status"; *val = "200"; return 0;
    case 26: *name = ":status"; *val = "304"; return 0;
    case 27: *name = ":status"; *val = "404"; return 0;
    case 28: *name = ":status"; *val = "503"; return 0;
    case 63: *name = ":status"; *val = "100"; return 0;
    case 64: *name = ":status"; *val = "204"; return 0;
    case 65: *name = ":status"; *val = "206"; return 0;
    case 66: *name = ":status"; *val = "302"; return 0;
    case 67: *name = ":status"; *val = "400"; return 0;
    case 68: *name = ":status"; *val = "403"; return 0;
    case 69: *name = ":status"; *val = "421"; return 0;
    case 70: *name = ":status"; *val = "425"; return 0;
    case 71: *name = ":status"; *val = "500"; return 0;
    default: *name = ""; return 0;
    }
}

static int decode_qpack_headers(h2_h3_auth_parser_t *p, const uint8_t *buf, size_t len) {
    size_t pos = 0;
    uint64_t ric = 0, delta_base = 0;
    if (qpack_dec_int(buf, len, &pos, 8, &ric) != 0) return -1;
    if (qpack_dec_int(buf, len, &pos, 7, &delta_base) != 0) return -1;
    if (ric != 0) {
        /* We advertised QPACK dynamic table capacity 0 */
        return -1;
    }

    char name_buf[256];
    char val_buf[2560];

    while (pos < len) {
        uint8_t b = buf[pos];
        if (b & 0x80U) {
            /* Indexed Field Line: 1 T Index(6+) */
            bool is_static = (b & 0x40U) != 0;
            uint64_t idx = 0;
            if (qpack_dec_int(buf, len, &pos, 6, &idx) != 0) return -1;
            if (!is_static) return -1;
            const char *sn = "", *sv = "";
            qpack_static_lookup(idx, &sn, &sv);
            if (*sn) record_header(p, sn, strlen(sn), sv, strlen(sv));
        } else if ((b & 0xc0U) == 0x40U) {
            /* Literal Field Line With Name Reference: 01 N T NameIdx(4+) */
            bool is_static = (b & 0x10U) != 0;
            uint64_t idx = 0;
            if (qpack_dec_int(buf, len, &pos, 4, &idx) != 0) return -1;
            if (!is_static) return -1;
            size_t vlen = 0;
            if (qpack_dec_str(buf, len, &pos, 7, 0x80U, val_buf, sizeof(val_buf), &vlen) != 0) {
                return -1;
            }
            const char *sn = "", *sv = "";
            qpack_static_lookup(idx, &sn, &sv);
            if (*sn) record_header(p, sn, strlen(sn), val_buf, vlen);
        } else if ((b & 0xe0U) == 0x20U) {
            /* Literal Field Line With Literal Name: 001 N H NameLen(3+) */
            size_t nlen = 0, vlen = 0;
            if (qpack_dec_str(buf, len, &pos, 3, 0x08U, name_buf, sizeof(name_buf), &nlen) != 0) {
                return -1;
            }
            if (qpack_dec_str(buf, len, &pos, 7, 0x80U, val_buf, sizeof(val_buf), &vlen) != 0) {
                return -1;
            }
            if (nlen > 0) record_header(p, name_buf, nlen, val_buf, vlen);
        } else {
            return -1;
        }
    }
    return 0;
}

void h2_h3_auth_parser_init(h2_h3_auth_parser_t *p) {
    memset(p, 0, sizeof(*p));
}

static int feed_varint(h2_h3_auth_parser_t *p, const uint8_t *data, size_t len,
                       size_t *pos, uint64_t *val) {
    while (*pos < len) {
        if (p->vlen == 0) {
            p->vbuf[p->vlen++] = data[(*pos)++];
        } else {
            size_t need = 1U << (p->vbuf[0] >> 6);
            if (p->vlen < need) p->vbuf[p->vlen++] = data[(*pos)++];
        }
        size_t need = 1U << (p->vbuf[0] >> 6);
        if (p->vlen == need) {
            int n = h2_varint_decode(p->vbuf, p->vlen, val);
            p->vlen = 0;
            return (n > 0) ? 1 : -1;
        }
    }
    return 0;
}

int h2_h3_auth_parser_feed(h2_h3_auth_parser_t *p, const uint8_t *data, size_t len) {
    if (p->done) return 1;
    if (p->err) return -1;
    size_t pos = 0;

    while (pos < len) {
        uint64_t v = 0;
        int rc;
        switch (p->state) {
        case 0: /* frame type */
            rc = feed_varint(p, data, len, &pos, &v);
            if (rc < 0) { p->err = true; return -1; }
            if (rc == 0) return 0;
            p->frame_type = v;
            p->vlen = 0;
            p->state = 1;
            break;

        case 1: /* frame length */
            rc = feed_varint(p, data, len, &pos, &v);
            if (rc < 0) { p->err = true; return -1; }
            if (rc == 0) return 0;
            p->frame_rem = v;
            p->hdr_len = 0;
            if (p->frame_type == H2_H3_FRAME_HEADERS && v > H2_H3_MAX_HDR_FRAME) {
                p->err = true;
                return -1;
            }
            if (v == 0) {
                p->state = 0;
            } else {
                p->state = 2;
            }
            break;

        case 2: { /* frame payload */
            size_t avail = len - pos;
            size_t take = (avail < p->frame_rem) ? avail : (size_t)p->frame_rem;
            if (p->frame_type == H2_H3_FRAME_HEADERS) {
                memcpy(p->hdr_buf + p->hdr_len, data + pos, take);
                p->hdr_len += take;
            }
            pos += take;
            p->frame_rem -= take;
            if (p->frame_rem == 0) {
                if (p->frame_type == H2_H3_FRAME_HEADERS) {
                    if (decode_qpack_headers(p, p->hdr_buf, p->hdr_len) != 0) {
                        p->err = true;
                        return -1;
                    }
                    p->done = true;
                    return 1;
                }
                p->state = 0;
            }
            break;
        }
        default:
            p->err = true;
            return -1;
        }
    }
    return 0;
}
