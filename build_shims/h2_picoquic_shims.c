/* Minimal provider shim so libpicoquic-core.a builds without minicrypto/cifra.
 * OpenSSL 1.1.1q (picotls-openssl) is the sole TLS/QUIC crypto provider.
 */
void picoquic_ptls_minicrypto_load(int unload)
{
    (void)unload;
}
