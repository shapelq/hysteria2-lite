#include <stdio.h>
#include <stdint.h>
#include "picoquic.h"
#include "picotls.h"
#include "picotls/openssl.h"
#include <openssl/crypto.h>

int main(void)
{
    uint64_t now = picoquic_current_time();
    picoquic_quic_t *quic = picoquic_create(
        4, NULL, NULL, NULL, "h3", NULL, NULL, NULL, NULL, NULL,
        now, NULL, NULL, NULL, 0);
    if (quic == NULL) {
        fprintf(stderr, "picoquic_create failed\n");
        return 1;
    }
    int r1 = picoquic_set_cipher_suite(quic, PTLS_CIPHER_SUITE_AES_128_GCM_SHA256);
    int r2 = picoquic_set_cipher_suite(quic, PTLS_CIPHER_SUITE_CHACHA20_POLY1305_SHA256);
    picoquic_set_default_tp_value(quic, picoquic_tp_max_datagram_frame_size, 1500);
    picoquic_set_default_idle_timeout(quic, 30000);
    printf("picoquic %s | openssl %s | aes128=%d chacha20=%d | now=%llu\n",
           PICOQUIC_VERSION, OpenSSL_version(OPENSSL_VERSION), r1, r2,
           (unsigned long long)now);
    picoquic_free(quic);
    return (r1 == 0 && r2 == 0) ? 0 : 2;
}
