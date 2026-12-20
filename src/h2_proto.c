#include "h2_proto.h"
#include "h2_common.h"

#include <string.h>

int h2_encode_tcp_request(const char *addr, uint8_t *out, size_t cap) {
    if (!addr || !*addr) return -1;
    size_t addr_len = strlen(addr);
    if (addr_len == 0 || addr_len > H2_MAX_ADDR_LEN) return -1;

    /* Match Hysteria 2 padding range [64, 512), keep compact (64..191) to save bytes */
    size_t pad_len = 64U + (h2_rand_u32() % 128U);
    size_t need = h2_varint_len(H2_TCP_REQUEST_TYPE) +
                  h2_varint_len(addr_len) + addr_len +
                  h2_varint_len(pad_len) + pad_len;
    if (need > cap) return -1;

    size_t off = 0;
    off += h2_varint_encode(out + off, cap - off, H2_TCP_REQUEST_TYPE);
    off += h2_varint_encode(out + off, cap - off, addr_len);
    memcpy(out + off, addr, addr_len);
    off += addr_len;
    off += h2_varint_encode(out + off, cap - off, pad_len);
    h2_rand_alnum((char *)(out + off), pad_len);
    off += pad_len;
    return (int)off;
}

void h2_tcprsp_init(h2_tcprsp_parser_t *p) {
    memset(p, 0, sizeof(*p));
    p->state = H2_TCPRSP_STATUS;
}

/* Incrementally read a QUIC varint across chunk boundaries.
 * Returns 1 when complete (*val set), 0 if need more, -1 on error. */
static int feed_varint(h2_tcprsp_parser_t *p, const uint8_t *data, size_t len,
                       size_t *pos, uint64_t *val) {
    while (*pos < len) {
        if (p->vlen == 0) {
            p->vbuf[p->vlen++] = data[(*pos)++];
        } else {
            size_t need = 1U << (p->vbuf[0] >> 6);
            if (p->vlen < need) {
                p->vbuf[p->vlen++] = data[(*pos)++];
            }
        }
        size_t need = 1U << (p->vbuf[0] >> 6);
        if (p->vlen == need) {
            int n = h2_varint_decode(p->vbuf, p->vlen, val);
            p->vlen = 0;
            if (n <= 0) return -1;
            return 1;
        }
    }
    return 0;
}

int h2_tcprsp_feed(h2_tcprsp_parser_t *p, const uint8_t *data, size_t len, size_t *consumed) {
    size_t pos = 0;
    *consumed = 0;

    while (pos < len) {
        uint64_t v = 0;
        int rc;
        switch (p->state) {
        case H2_TCPRSP_STATUS:
            p->status = data[pos++];
            p->vlen = 0;
            p->state = H2_TCPRSP_MSG_LEN;
            break;

        case H2_TCPRSP_MSG_LEN:
            rc = feed_varint(p, data, len, &pos, &v);
            if (rc < 0) { p->state = H2_TCPRSP_ERR; *consumed = pos; return -1; }
            if (rc == 0) { *consumed = pos; return 0; }
            if (v > H2_MAX_MSG_LEN) { p->state = H2_TCPRSP_ERR; *consumed = pos; return -1; }
            p->remaining = v;
            p->msg_len = 0;
            p->state = (v > 0) ? H2_TCPRSP_MSG_BODY : H2_TCPRSP_PAD_LEN;
            break;

        case H2_TCPRSP_MSG_BODY: {
            size_t avail = len - pos;
            size_t take = (avail < p->remaining) ? avail : (size_t)p->remaining;
            if (p->msg_len < sizeof(p->msg) - 1) {
                size_t room = sizeof(p->msg) - 1 - p->msg_len;
                size_t cp = (take < room) ? take : room;
                memcpy(p->msg + p->msg_len, data + pos, cp);
                p->msg_len = (uint16_t)(p->msg_len + cp);
                p->msg[p->msg_len] = '\0';
            }
            pos += take;
            p->remaining -= take;
            if (p->remaining == 0) {
                p->vlen = 0;
                p->state = H2_TCPRSP_PAD_LEN;
            }
            break;
        }

        case H2_TCPRSP_PAD_LEN:
            rc = feed_varint(p, data, len, &pos, &v);
            if (rc < 0) { p->state = H2_TCPRSP_ERR; *consumed = pos; return -1; }
            if (rc == 0) { *consumed = pos; return 0; }
            if (v > H2_MAX_PAD_LEN) { p->state = H2_TCPRSP_ERR; *consumed = pos; return -1; }
            p->remaining = v;
            if (v > 0) {
                p->state = H2_TCPRSP_PAD_BODY;
            } else {
                p->state = H2_TCPRSP_DONE;
                *consumed = pos;
                return 1;
            }
            break;

        case H2_TCPRSP_PAD_BODY: {
            size_t avail = len - pos;
            size_t take = (avail < p->remaining) ? avail : (size_t)p->remaining;
            pos += take;
            p->remaining -= take;
            if (p->remaining == 0) {
                p->state = H2_TCPRSP_DONE;
                *consumed = pos;
                return 1;
            }
            break;
        }

        case H2_TCPRSP_DONE:
            *consumed = pos;
            return 1;

        default:
            *consumed = pos;
            return -1;
        }
    }

    *consumed = pos;
    return (p->state == H2_TCPRSP_DONE) ? 1 : 0;
}

size_t h2_udp_header_size(size_t addr_len) {
    return 8U + h2_varint_len(addr_len) + addr_len;
}

int h2_udp_encode(const h2_udp_msg_t *m, uint8_t *out, size_t cap) {
    if (!m || !m->addr || m->addr_len == 0 || m->addr_len > H2_MAX_ADDR_LEN) {
        return -1;
    }
    size_t vlen = h2_varint_len(m->addr_len);
    size_t need = 8U + vlen + m->addr_len + m->data_len;
    if (need > cap) return -1;

    out[0] = (uint8_t)(m->session_id >> 24);
    out[1] = (uint8_t)(m->session_id >> 16);
    out[2] = (uint8_t)(m->session_id >> 8);
    out[3] = (uint8_t)(m->session_id);
    out[4] = (uint8_t)(m->packet_id >> 8);
    out[5] = (uint8_t)(m->packet_id);
    out[6] = m->frag_id;
    out[7] = m->frag_count;
    size_t off = 8U;
    off += h2_varint_encode(out + off, cap - off, m->addr_len);
    memcpy(out + off, m->addr, m->addr_len);
    off += m->addr_len;
    if (m->data_len > 0 && m->data) {
        memcpy(out + off, m->data, m->data_len);
        off += m->data_len;
    }
    return (int)off;
}

int h2_udp_decode(const uint8_t *buf, size_t len, h2_udp_msg_t *out) {
    if (!buf || !out || len < 10U) return -1;
    out->session_id = ((uint32_t)buf[0] << 24) |
                      ((uint32_t)buf[1] << 16) |
                      ((uint32_t)buf[2] << 8) |
                      (uint32_t)buf[3];
    out->packet_id = (uint16_t)(((uint16_t)buf[4] << 8) | (uint16_t)buf[5]);
    out->frag_id = buf[6];
    out->frag_count = buf[7];

    uint64_t addr_len = 0;
    int vn = h2_varint_decode(buf + 8, len - 8, &addr_len);
    if (vn <= 0 || addr_len == 0 || addr_len > H2_MAX_MSG_LEN) return -1;

    size_t hdr_end = 8U + (size_t)vn + (size_t)addr_len;
    /* Match reference ParseUDPMessage: require >= 1 byte of payload */
    if (len <= hdr_end) return -1;

    out->addr = buf + 8U + (size_t)vn;
    out->addr_len = (size_t)addr_len;
    out->data = buf + hdr_end;
    out->data_len = len - hdr_end;
    return 0;
}

void h2_defrag_init(h2_defragger_t *d) {
    memset(d, 0, sizeof(*d));
}

void h2_defrag_purge_session(h2_defragger_t *d, uint32_t session_id) {
    for (size_t i = 0; i < H2_DEFRAG_SLOTS; i++) {
        if (d->slots[i].in_use && d->slots[i].session_id == session_id) {
            d->slots[i].in_use = false;
        }
    }
}

int h2_defrag_feed(h2_defragger_t *d, const h2_udp_msg_t *m, uint64_t now_ms,
                   const uint8_t **out_addr, size_t *out_addr_len,
                   const uint8_t **out_data, size_t *out_data_len) {
    if (m->frag_count <= 1) {
        *out_addr = m->addr;
        *out_addr_len = m->addr_len;
        *out_data = m->data;
        *out_data_len = m->data_len;
        return 1;
    }
    /* Bound frag_count to keep slot memory tiny and predictable */
    if (m->frag_id >= m->frag_count || m->frag_count > 16U || m->addr_len >= 256U) {
        return 0;
    }

    /* Reclaim expired slots and search for matching (session_id, packet_id) */
    h2_defrag_slot_t *slot = NULL;
    h2_defrag_slot_t *free_slot = NULL;
    h2_defrag_slot_t *oldest_slot = &d->slots[0];

    for (size_t i = 0; i < H2_DEFRAG_SLOTS; i++) {
        h2_defrag_slot_t *s = &d->slots[i];
        if (s->in_use && (now_ms - s->created_ms) > H2_DEFRAG_TIMEOUT_MS) {
            s->in_use = false;
        }
        if (s->in_use) {
            if (s->session_id == m->session_id &&
                s->packet_id == m->packet_id &&
                s->frag_count == m->frag_count) {
                slot = s;
                break;
            }
            if (s->created_ms < oldest_slot->created_ms) {
                oldest_slot = s;
            }
        } else if (!free_slot) {
            free_slot = s;
        }
    }

    if (!slot) {
        slot = free_slot ? free_slot : oldest_slot;
        memset(slot, 0, sizeof(*slot));
        slot->in_use = true;
        slot->session_id = m->session_id;
        slot->packet_id = m->packet_id;
        slot->frag_count = m->frag_count;
        slot->addr_len = (uint16_t)m->addr_len;
        memcpy(slot->addr, m->addr, m->addr_len);
        slot->created_ms = now_ms;
    }

    uint8_t idx = m->frag_id;
    uint8_t byte_i = idx >> 3;
    uint8_t bit_m = (uint8_t)(1U << (idx & 7U));
    if (slot->frag_seen[byte_i] & bit_m) {
        return 0; /* duplicate fragment */
    }

    /* Hysteria 2 fragmentation splits evenly into maxPayloadSize chunks;
     * every fragment except the last has identical chunk_size. */
    if (idx < m->frag_count - 1) {
        if (slot->chunk_size == 0) {
            slot->chunk_size = (uint16_t)m->data_len;
        } else if (slot->chunk_size != m->data_len) {
            slot->in_use = false;
            return 0;
        }
    }
    if (slot->chunk_size == 0) {
        /* Last fragment arrived first; infer offset only when a non-last fragment arrives.
         * Wait: stash last fragment at the end of slot->data temporarily?
         * Simple safe approach: store non-last length mismatch safely by storing exact tail
         * at H2_MAX_UDP_SIZE - m->data_len until chunk_size is learned. */
        if (m->data_len > H2_MAX_UDP_SIZE) {
            slot->in_use = false;
            return 0;
        }
        size_t tail_off = H2_MAX_UDP_SIZE - m->data_len;
        memcpy(slot->data + tail_off, m->data, m->data_len);
        slot->frag_lens[idx] = (uint16_t)m->data_len;
        slot->frag_seen[byte_i] |= bit_m;
        slot->last_stashed = true;
        slot->received_mask_bits++;
        slot->total_len = (uint16_t)(slot->total_len + m->data_len);
        return 0;
    }

    size_t write_off = (size_t)idx * slot->chunk_size;
    if (write_off + m->data_len > H2_MAX_UDP_SIZE) {
        slot->in_use = false;
        return 0;
    }
    /* If last fragment was stashed at the tail earlier, move it into place now */
    uint8_t last = (uint8_t)(m->frag_count - 1);
    if (slot->last_stashed) {
        size_t l_len = slot->frag_lens[last];
        size_t l_dst = (size_t)last * slot->chunk_size;
        if (l_dst + l_len > H2_MAX_UDP_SIZE) {
            slot->in_use = false;
            return 0;
        }
        memmove(slot->data + l_dst, slot->data + (H2_MAX_UDP_SIZE - l_len), l_len);
        slot->last_stashed = false;
    }

    memcpy(slot->data + write_off, m->data, m->data_len);
    slot->frag_lens[idx] = (uint16_t)m->data_len;
    slot->frag_seen[byte_i] |= bit_m;
    slot->received_mask_bits++;
    slot->total_len = (uint16_t)(slot->total_len + m->data_len);

    if (slot->received_mask_bits == slot->frag_count) {
        size_t assembled = (size_t)(m->frag_count - 1) * slot->chunk_size + slot->frag_lens[last];
        slot->in_use = false;
        if (assembled > H2_MAX_UDP_SIZE) {
            return 0;
        }
        *out_addr = slot->addr;
        *out_addr_len = slot->addr_len;
        *out_data = slot->data;
        *out_data_len = assembled;
        return 1;
    }
    return 0;
}
