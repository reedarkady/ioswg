#ifndef WG_CRYPTO_H
#define WG_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Constant-time memory comparison: returns 0 if equal, non-zero otherwise */
int wg_timingsafe_bcmp(const void *a, const void *b, size_t len);
void wg_memzero(void *p, size_t len);

/* Random bytes (uses arc4random_buf on Darwin, /dev/urandom on Linux) */
int wg_random_bytes(void *buf, size_t len);

/* BLAKE2s (RFC 7693) */
#define WG_BLAKE2S_HASH_SIZE 32
#define WG_BLAKE2S_BLOCK_SIZE 64

typedef struct {
    uint32_t h[8];
    uint32_t t[2];
    uint32_t f[2];
    uint8_t  buf[WG_BLAKE2S_BLOCK_SIZE];
    size_t   buflen;
    size_t   outlen;
} wg_blake2s_ctx;

void wg_blake2s_init(wg_blake2s_ctx *ctx, size_t outlen, const uint8_t *key, size_t keylen);
void wg_blake2s_update(wg_blake2s_ctx *ctx, const uint8_t *in, size_t inlen);
void wg_blake2s_final(wg_blake2s_ctx *ctx, uint8_t *out);
void wg_blake2s(uint8_t *out, size_t outlen, const uint8_t *key, size_t keylen,
                const uint8_t *in, size_t inlen);

/* HMAC-BLAKE2s and WireGuard KDF1 / KDF2 / KDF3 */
void wg_hmac_blake2s(uint8_t out[32], const uint8_t *key, size_t keylen,
                     const uint8_t *in, size_t inlen);
void wg_kdf1(uint8_t out1[32], const uint8_t key[32], const uint8_t *in, size_t inlen);
void wg_kdf2(uint8_t out1[32], uint8_t out2[32], const uint8_t key[32],
             const uint8_t *in, size_t inlen);
void wg_kdf3(uint8_t out1[32], uint8_t out2[32], uint8_t out3[32],
             const uint8_t key[32], const uint8_t *in, size_t inlen);

/* X25519 (RFC 7748) */
void wg_x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]);
void wg_x25519_base(uint8_t pub[32], const uint8_t priv[32]);

/* ChaCha20-Poly1305 (RFC 8439) */
void wg_aead_encrypt(uint8_t *dst, const uint8_t *src, size_t src_len,
                     const uint8_t *ad, size_t ad_len,
                     uint64_t nonce, const uint8_t key[32]);
int wg_aead_decrypt(uint8_t *dst, const uint8_t *src, size_t src_len,
                    const uint8_t *ad, size_t ad_len,
                    uint64_t nonce, const uint8_t key[32]);

/* XChaCha20-Poly1305 (24-byte nonce, used for WireGuard Cookie Reply) */
void wg_xaead_encrypt(uint8_t *dst, const uint8_t *src, size_t src_len,
                      const uint8_t *ad, size_t ad_len,
                      const uint8_t nonce[24], const uint8_t key[32]);
int wg_xaead_decrypt(uint8_t *dst, const uint8_t *src, size_t src_len,
                     const uint8_t *ad, size_t ad_len,
                     const uint8_t nonce[24], const uint8_t key[32]);

/* TAI64N timestamp (12 bytes) */
void wg_tai64n_now(uint8_t out[12]);

#ifdef __cplusplus
}
#endif

#endif /* WG_CRYPTO_H */
