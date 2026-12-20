#ifndef H2_PROTO_H
#define H2_PROTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define H2_TCP_REQUEST_TYPE  0x401ULL
#define H2_MAX_ADDR_LEN      2048U
#define H2_MAX_MSG_LEN       2048U
#define H2_MAX_PAD_LEN       4096U
#define H2_MAX_UDP_SIZE      4096U
#define H2_DEFRAG_SLOTS      16U
#define H2_DEFRAG_TIMEOUT_MS 5000U

/* Build Hysteria 2 TCP request:
 *   [varint 0x401][varint addr_len][addr][varint pad_len][pad]
 * Returns total bytes written (>0), or -1 on error. */
int h2_encode_tcp_request(const char *addr, uint8_t *out, size_t cap);

/* Streaming Hysteria 2 TCP response parser:
 *   [u8 status][varint msg_len][msg][varint pad_len][pad] */
typedef enum {
    H2_TCPRSP_STATUS = 0,
    H2_TCPRSP_MSG_LEN,
    H2_TCPRSP_MSG_BODY,
    H2_TCPRSP_PAD_LEN,
    H2_TCPRSP_PAD_BODY,
    H2_TCPRSP_DONE,
    H2_TCPRSP_ERR
} h2_tcprsp_state_t;

typedef struct {
    h2_tcprsp_state_t state;
    uint8_t status;      /* 0 = OK, 1 = Error */
    uint8_t vbuf[8];
    uint8_t vlen;
    uint64_t remaining;
    uint16_t msg_len;
    char msg[128];
} h2_tcprsp_parser_t;

void h2_tcprsp_init(h2_tcprsp_parser_t *p);
/* Feeds bytes from stream. Sets *consumed to bytes consumed by header.
 * Returns: 0 = need more, 1 = done (check p->status), -1 = protocol error */
int h2_tcprsp_feed(h2_tcprsp_parser_t *p, const uint8_t *data, size_t len, size_t *consumed);

/* Hysteria 2 UDP datagram framing (RFC 9221):
 *   [u32 BE session_id][u16 BE packet_id][u8 frag_id][u8 frag_count][varint addr_len][addr][data] */
typedef struct {
    uint32_t session_id;
    uint16_t packet_id;
    uint8_t frag_id;
    uint8_t frag_count;
    const uint8_t *addr;
    size_t addr_len;
    const uint8_t *data;
    size_t data_len;
} h2_udp_msg_t;

size_t h2_udp_header_size(size_t addr_len);
/* Returns encoded length (>0), or -1 if buffer too small / invalid */
int h2_udp_encode(const h2_udp_msg_t *m, uint8_t *out, size_t cap);
/* Zero-copy parse pointing into buf. Returns 0 on success, -1 on error */
int h2_udp_decode(const uint8_t *buf, size_t len, h2_udp_msg_t *out);

/* Bounded 16-slot UDP defragmenter with expiry */
typedef struct {
    bool in_use;
    uint32_t session_id;
    uint16_t packet_id;
    uint8_t frag_count;
    uint8_t received_mask_bits; /* count of distinct frags received */
    uint8_t frag_seen[2];       /* bitmap up to 16 frags */
    bool last_stashed;          /* last frag temporarily stored at tail of data[] */
    uint16_t frag_lens[16];
    uint16_t addr_len;
    uint8_t addr[256];
    uint16_t total_len;
    uint64_t created_ms;
    uint16_t chunk_size;
    uint8_t data[H2_MAX_UDP_SIZE];
} h2_defrag_slot_t;

typedef struct {
    h2_defrag_slot_t slots[H2_DEFRAG_SLOTS];
} h2_defragger_t;

void h2_defrag_init(h2_defragger_t *d);
void h2_defrag_purge_session(h2_defragger_t *d, uint32_t session_id);
/* Feed a parsed UDP message.
 * - If unfragmented (frag_count <= 1), copies pointer directly to *out_addr and *out_data and returns 1.
 * - If fragmented and now complete, outputs assembled message into *out_addr and *out_data
 *   (valid until next h2_defrag_feed call) and returns 1.
 * - If incomplete or invalid/dropped, returns 0. */
int h2_defrag_feed(h2_defragger_t *d, const h2_udp_msg_t *m, uint64_t now_ms,
                   const uint8_t **out_addr, size_t *out_addr_len,
                   const uint8_t **out_data, size_t *out_data_len);

#endif
