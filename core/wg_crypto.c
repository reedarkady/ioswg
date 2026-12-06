#include "wg_crypto.h"
#include <string.h>
#include <stdlib.h>
#include <sys/time.h>

#if defined(__APPLE__)
#include <stdlib.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

/* ========================================================================= */
/* Utilities                                                                 */
/* ========================================================================= */

int wg_timingsafe_bcmp(const void *a, const void *b, size_t len) {
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= pa[i] ^ pb[i];
    }
    return diff != 0;
}

void wg_memzero(void *p, size_t len) {
    volatile uint8_t *vp = (volatile uint8_t *)p;
    while (len--) {
        *vp++ = 0;
    }
}

int wg_random_bytes(void *buf, size_t len) {
#if defined(__APPLE__)
    arc4random_buf(buf, len);
    return 0;
#else
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return -1;
    size_t done = 0;
    while (done < len) {
        ssize_t n = read(fd, (uint8_t *)buf + done, len - done);
        if (n <= 0) {
            close(fd);
            return -1;
        }
        done += (size_t)n;
    }
    close(fd);
    return 0;
#endif
}

static inline uint32_t load32_le(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline void store32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xff);
    p[1] = (uint8_t)((v >> 8) & 0xff);
    p[2] = (uint8_t)((v >> 16) & 0xff);
    p[3] = (uint8_t)((v >> 24) & 0xff);
}

static inline void store64_le(uint8_t *p, uint64_t v) {
    store32_le(p, (uint32_t)(v & 0xffffffffULL));
    store32_le(p + 4, (uint32_t)(v >> 32));
}

static inline uint32_t rotr32(uint32_t x, int n) {
    return (x >> n) | (x << (32 - n));
}

static inline uint32_t rotl32(uint32_t x, int n) {
    return (x << n) | (x >> (32 - n));
}

/* ========================================================================= */
/* BLAKE2s (RFC 7693)                                                        */
/* ========================================================================= */

static const uint32_t blake2s_iv[8] = {
    0x6A09E667U, 0xBB67AE85U, 0x3C6EF372U, 0xA54FF53AU,
    0x510E527FU, 0x9B05688CU, 0x1F83D9ABU, 0x5BE0CD19U
};

static const uint8_t blake2s_sigma[10][16] = {
    { 0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15 },
    { 14, 10,  4,  8,  9, 15, 13,  6,  1, 12,  0,  2, 11,  7,  5,  3 },
    { 11,  8, 12,  0,  5,  2, 15, 13, 10, 14,  3,  6,  7,  1,  9,  4 },
    { 7,  9,  3,  1, 13, 12, 11, 14,  2,  6,  5, 10,  4,  0, 15,  8 },
    { 9,  0,  5,  7,  2,  4, 10, 15, 14,  1, 11, 12,  6,  8,  3, 13 },
    { 2, 12,  6, 10,  0, 11,  8,  3,  4, 13,  7,  5, 15, 14,  1,  9 },
    { 12,  5,  1, 15, 14, 13,  4, 10,  0,  7,  6,  3,  9,  2,  8, 11 },
    { 13, 11,  7, 14, 12,  1,  3,  9,  5,  0, 15,  4,  8,  6,  2, 10 },
    { 6, 15, 14,  9, 11,  3,  0,  8, 12,  2, 13,  7,  1,  4, 10,  5 },
    { 10,  2,  8,  4,  7,  6,  1,  5, 15, 11,  9, 14,  3, 12, 13,  0 }
};

static void blake2s_compress(wg_blake2s_ctx *ctx, const uint8_t block[64]) {
    uint32_t m[16];
    uint32_t v[16];

    for (int i = 0; i < 16; i++) {
        m[i] = load32_le(block + i * 4);
    }
    for (int i = 0; i < 8; i++) {
        v[i] = ctx->h[i];
        v[i + 8] = blake2s_iv[i];
    }
    v[12] ^= ctx->t[0];
    v[13] ^= ctx->t[1];
    v[14] ^= ctx->f[0];
    v[15] ^= ctx->f[1];

#define B2S_G(r, i, a, b, c, d) do { \
    a = a + b + m[blake2s_sigma[r][2 * i + 0]]; \
    d = rotr32(d ^ a, 16); \
    c = c + d; \
    b = rotr32(b ^ c, 12); \
    a = a + b + m[blake2s_sigma[r][2 * i + 1]]; \
    d = rotr32(d ^ a, 8); \
    c = c + d; \
    b = rotr32(b ^ c, 7); \
} while (0)

    for (int r = 0; r < 10; r++) {
        B2S_G(r, 0, v[0], v[4], v[8],  v[12]);
        B2S_G(r, 1, v[1], v[5], v[9],  v[13]);
        B2S_G(r, 2, v[2], v[6], v[10], v[14]);
        B2S_G(r, 3, v[3], v[7], v[11], v[15]);
        B2S_G(r, 4, v[0], v[5], v[10], v[15]);
        B2S_G(r, 5, v[1], v[6], v[11], v[12]);
        B2S_G(r, 6, v[2], v[7], v[8],  v[13]);
        B2S_G(r, 7, v[3], v[4], v[9],  v[14]);
    }
#undef B2S_G

    for (int i = 0; i < 8; i++) {
        ctx->h[i] ^= v[i] ^ v[i + 8];
    }
}

void wg_blake2s_init(wg_blake2s_ctx *ctx, size_t outlen, const uint8_t *key, size_t keylen) {
    memset(ctx, 0, sizeof(*ctx));
    for (int i = 0; i < 8; i++) {
        ctx->h[i] = blake2s_iv[i];
    }
    ctx->outlen = outlen;
    ctx->h[0] ^= 0x01010000U ^ ((uint32_t)keylen << 8) ^ (uint32_t)outlen;

    if (keylen > 0 && key != NULL) {
        uint8_t block[64];
        memset(block, 0, sizeof(block));
        memcpy(block, key, keylen);
        wg_blake2s_update(ctx, block, 64);
        wg_memzero(block, sizeof(block));
    }
}

void wg_blake2s_update(wg_blake2s_ctx *ctx, const uint8_t *in, size_t inlen) {
    if (inlen == 0) return;
    if (ctx->buflen > 0) {
        size_t fill = 64 - ctx->buflen;
        if (inlen > fill) {
            memcpy(ctx->buf + ctx->buflen, in, fill);
            ctx->t[0] += 64;
            if (ctx->t[0] < 64) ctx->t[1]++;
            blake2s_compress(ctx, ctx->buf);
            ctx->buflen = 0;
            in += fill;
            inlen -= fill;
        }
    }
    while (inlen > 64) {
        ctx->t[0] += 64;
        if (ctx->t[0] < 64) ctx->t[1]++;
        blake2s_compress(ctx, in);
        in += 64;
        inlen -= 64;
    }
    if (inlen > 0) {
        memcpy(ctx->buf + ctx->buflen, in, inlen);
        ctx->buflen += inlen;
    }
}

void wg_blake2s_final(wg_blake2s_ctx *ctx, uint8_t *out) {
    uint8_t buffer[32];
    ctx->t[0] += (uint32_t)ctx->buflen;
    if (ctx->t[0] < ctx->buflen) ctx->t[1]++;
    ctx->f[0] = 0xFFFFFFFFU;
    memset(ctx->buf + ctx->buflen, 0, 64 - ctx->buflen);
    blake2s_compress(ctx, ctx->buf);
    for (int i = 0; i < 8; i++) {
        store32_le(buffer + i * 4, ctx->h[i]);
    }
    memcpy(out, buffer, ctx->outlen);
    wg_memzero(buffer, sizeof(buffer));
    wg_memzero(ctx, sizeof(*ctx));
}

void wg_blake2s(uint8_t *out, size_t outlen, const uint8_t *key, size_t keylen,
                const uint8_t *in, size_t inlen) {
    wg_blake2s_ctx ctx;
    wg_blake2s_init(&ctx, outlen, key, keylen);
    wg_blake2s_update(&ctx, in, inlen);
    wg_blake2s_final(&ctx, out);
}

void wg_hmac_blake2s(uint8_t out[32], const uint8_t *key, size_t keylen,
                     const uint8_t *in, size_t inlen) {
    uint8_t k_ipad[64];
    uint8_t k_opad[64];
    uint8_t tk[32];
    wg_blake2s_ctx ctx;

    if (keylen > 64) {
        wg_blake2s(tk, 32, NULL, 0, key, keylen);
        key = tk;
        keylen = 32;
    }
    memset(k_ipad, 0x36, 64);
    memset(k_opad, 0x5c, 64);
    for (size_t i = 0; i < keylen; i++) {
        k_ipad[i] ^= key[i];
        k_opad[i] ^= key[i];
    }

    uint8_t inner[32];
    wg_blake2s_init(&ctx, 32, NULL, 0);
    wg_blake2s_update(&ctx, k_ipad, 64);
    wg_blake2s_update(&ctx, in, inlen);
    wg_blake2s_final(&ctx, inner);

    wg_blake2s_init(&ctx, 32, NULL, 0);
    wg_blake2s_update(&ctx, k_opad, 64);
    wg_blake2s_update(&ctx, inner, 32);
    wg_blake2s_final(&ctx, out);

    wg_memzero(k_ipad, sizeof(k_ipad));
    wg_memzero(k_opad, sizeof(k_opad));
    wg_memzero(tk, sizeof(tk));
    wg_memzero(inner, sizeof(inner));
}

void wg_kdf1(uint8_t out1[32], const uint8_t key[32], const uint8_t *in, size_t inlen) {
    uint8_t prk[32];
    uint8_t one = 0x01;
    wg_hmac_blake2s(prk, key, 32, in, inlen);
    wg_hmac_blake2s(out1, prk, 32, &one, 1);
    wg_memzero(prk, sizeof(prk));
}

void wg_kdf2(uint8_t out1[32], uint8_t out2[32], const uint8_t key[32],
             const uint8_t *in, size_t inlen) {
    uint8_t prk[32];
    uint8_t buf[33];
    uint8_t one = 0x01;
    wg_hmac_blake2s(prk, key, 32, in, inlen);
    wg_hmac_blake2s(out1, prk, 32, &one, 1);
    memcpy(buf, out1, 32);
    buf[32] = 0x02;
    wg_hmac_blake2s(out2, prk, 32, buf, 33);
    wg_memzero(prk, sizeof(prk));
    wg_memzero(buf, sizeof(buf));
}

void wg_kdf3(uint8_t out1[32], uint8_t out2[32], uint8_t out3[32],
             const uint8_t key[32], const uint8_t *in, size_t inlen) {
    uint8_t prk[32];
    uint8_t buf[33];
    uint8_t one = 0x01;
    wg_hmac_blake2s(prk, key, 32, in, inlen);
    wg_hmac_blake2s(out1, prk, 32, &one, 1);
    memcpy(buf, out1, 32);
    buf[32] = 0x02;
    wg_hmac_blake2s(out2, prk, 32, buf, 33);
    memcpy(buf, out2, 32);
    buf[32] = 0x03;
    wg_hmac_blake2s(out3, prk, 32, buf, 33);
    wg_memzero(prk, sizeof(prk));
    wg_memzero(buf, sizeof(buf));
}

/* ========================================================================= */
/* X25519 (TweetNaCl / Curve25519 portable C99)                              */
/* ========================================================================= */

typedef int64_t gf[16];

static void car25519(gf o) {
    int64_t c;
    for (int i = 0; i < 16; i++) {
        o[i] += (1LL << 16);
        c = o[i] >> 16;
        o[(i + 1) * (i < 15)] += c - 1 + 37 * (c - 1) * (i == 15);
        o[i] -= c << 16;
    }
}

static void sel25519(gf p, gf q, int b) {
    int64_t t, c = ~(b - 1);
    for (int i = 0; i < 16; i++) {
        t = c & (p[i] ^ q[i]);
        p[i] ^= t;
        q[i] ^= t;
    }
}

static void pack25519(uint8_t *o, const gf n) {
    int64_t b;
    gf m, t;
    for (int i = 0; i < 16; i++) t[i] = n[i];
    car25519(t);
    car25519(t);
    car25519(t);
    for (int j = 0; j < 2; j++) {
        m[0] = t[0] - 0xffed;
        for (int i = 1; i < 15; i++) {
            m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
        b = (m[15] >> 16) & 1;
        m[14] &= 0xffff;
        sel25519(t, m, (int)(1 - b));
    }
    for (int i = 0; i < 16; i++) {
        o[2 * i] = (uint8_t)(t[i] & 0xff);
        o[2 * i + 1] = (uint8_t)(t[i] >> 8);
    }
}

static void unpack25519(gf o, const uint8_t *n) {
    for (int i = 0; i < 16; i++) {
        o[i] = (int64_t)n[2 * i] + ((int64_t)n[2 * i + 1] << 8);
    }
    o[15] &= 0x7fff;
}

static void A(gf o, const gf a, const gf b) {
    for (int i = 0; i < 16; i++) o[i] = a[i] + b[i];
}

static void Z(gf o, const gf a, const gf b) {
    for (int i = 0; i < 16; i++) o[i] = a[i] - b[i];
}

static void M(gf o, const gf a, const gf b) {
    int64_t t[31];
    for (int i = 0; i < 31; i++) t[i] = 0;
    for (int i = 0; i < 16; i++) {
        for (int j = 0; j < 16; j++) {
            t[i + j] += a[i] * b[j];
        }
    }
    for (int i = 0; i < 15; i++) t[i] += 38 * t[i + 16];
    for (int i = 0; i < 16; i++) o[i] = t[i];
    car25519(o);
    car25519(o);
}

static void S(gf o, const gf a) {
    M(o, a, a);
}

static void inv25519(gf o, const gf i) {
    gf c;
    for (int a = 0; a < 16; a++) c[a] = i[a];
    for (int a = 253; a >= 0; a--) {
        S(c, c);
        if (a != 2 && a != 4) M(c, c, i);
    }
    for (int a = 0; a < 16; a++) o[a] = c[a];
}

void wg_x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]) {
    uint8_t z[32];
    gf x, a, b, c, d, e, f;
    static const gf _121665 = {0xDB41, 1};

    for (int i = 0; i < 32; i++) z[i] = scalar[i];
    z[31] = (z[31] & 127) | 64;
    z[0] &= 248;

    unpack25519(x, point);
    for (int i = 0; i < 16; i++) {
        b[i] = x[i];
        d[i] = a[i] = c[i] = 0;
    }
    a[0] = d[0] = 1;

    for (int i = 254; i >= 0; --i) {
        int r = (z[i >> 3] >> (i & 7)) & 1;
        sel25519(a, b, r);
        sel25519(c, d, r);
        A(e, a, c);
        Z(a, a, c);
        A(c, b, d);
        Z(b, b, d);
        S(d, e);
        S(f, a);
        M(a, c, a);
        M(c, b, e);
        A(e, a, c);
        Z(a, a, c);
        S(b, a);
        Z(c, d, f);
        M(a, c, _121665);
        A(a, a, d);
        M(c, c, a);
        M(a, d, f);
        M(d, b, x);
        S(b, e);
        sel25519(a, b, r);
        sel25519(c, d, r);
    }
    inv25519(c, c);
    M(a, a, c);
    pack25519(out, a);
    wg_memzero(z, sizeof(z));
}

void wg_x25519_base(uint8_t pub[32], const uint8_t priv[32]) {
    static const uint8_t basepoint[32] = {9};
    wg_x25519(pub, priv, basepoint);
}

/* ========================================================================= */
/* ChaCha20 & HChaCha20 (RFC 8439)                                           */
/* ========================================================================= */

#define QR(a, b, c, d) do { \
    a += b; d = rotl32(d ^ a, 16); \
    c += d; b = rotl32(b ^ c, 12); \
    a += b; d = rotl32(d ^ a, 8); \
    c += d; b = rotl32(b ^ c, 7); \
} while (0)

static void chacha20_block(uint32_t out[16], const uint32_t in[16]) {
    uint32_t x[16];
    for (int i = 0; i < 16; i++) x[i] = in[i];
    for (int i = 0; i < 10; i++) {
        QR(x[0], x[4], x[8],  x[12]);
        QR(x[1], x[5], x[9],  x[13]);
        QR(x[2], x[6], x[10], x[14]);
        QR(x[3], x[7], x[11], x[15]);
        QR(x[0], x[5], x[10], x[15]);
        QR(x[1], x[6], x[11], x[12]);
        QR(x[2], x[7], x[8],  x[13]);
        QR(x[3], x[4], x[9],  x[14]);
    }
    for (int i = 0; i < 16; i++) out[i] = x[i] + in[i];
}

static void hchacha20(uint8_t out[32], const uint8_t key[32], const uint8_t nonce16[16]) {
    uint32_t x[16];
    x[0] = 0x61707865U; x[1] = 0x3320646eU; x[2] = 0x79622d32U; x[3] = 0x6b206574U;
    for (int i = 0; i < 8; i++) x[4 + i] = load32_le(key + i * 4);
    for (int i = 0; i < 4; i++) x[12 + i] = load32_le(nonce16 + i * 4);
    for (int i = 0; i < 10; i++) {
        QR(x[0], x[4], x[8],  x[12]);
        QR(x[1], x[5], x[9],  x[13]);
        QR(x[2], x[6], x[10], x[14]);
        QR(x[3], x[7], x[11], x[15]);
        QR(x[0], x[5], x[10], x[15]);
        QR(x[1], x[6], x[11], x[12]);
        QR(x[2], x[7], x[8],  x[13]);
        QR(x[3], x[4], x[9],  x[14]);
    }
    for (int i = 0; i < 4; i++) store32_le(out + i * 4, x[i]);
    for (int i = 0; i < 4; i++) store32_le(out + 16 + i * 4, x[12 + i]);
    wg_memzero(x, sizeof(x));
}

static void chacha20_xor(uint8_t *dst, const uint8_t *src, size_t len,
                         const uint8_t key[32], const uint8_t nonce12[12], uint32_t counter) {
    uint32_t state[16], block[16];
    uint8_t ks[64];

    state[0] = 0x61707865U; state[1] = 0x3320646eU;
    state[2] = 0x79622d32U; state[3] = 0x6b206574U;
    for (int i = 0; i < 8; i++) state[4 + i] = load32_le(key + i * 4);
    state[12] = counter;
    state[13] = load32_le(nonce12 + 0);
    state[14] = load32_le(nonce12 + 4);
    state[15] = load32_le(nonce12 + 8);

    size_t off = 0;
    while (off < len) {
        chacha20_block(block, state);
        for (int i = 0; i < 16; i++) store32_le(ks + i * 4, block[i]);
        size_t chunk = len - off;
        if (chunk > 64) chunk = 64;
        for (size_t i = 0; i < chunk; i++) {
            dst[off + i] = src[off + i] ^ ks[i];
        }
        state[12]++;
        off += chunk;
    }
    wg_memzero(state, sizeof(state));
    wg_memzero(block, sizeof(block));
    wg_memzero(ks, sizeof(ks));
}

/* ========================================================================= */
/* Poly1305 (RFC 8439, 32-bit safe limbs)                                    */
/* ========================================================================= */

typedef struct {
    uint32_t r[5];
    uint32_t h[5];
    uint32_t pad[4];
    uint8_t  buf[16];
    size_t   leftover;
} poly1305_ctx;

static void poly1305_init(poly1305_ctx *ctx, const uint8_t key[32]) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->r[0] = (load32_le(key + 0)) & 0x3ffffff;
    ctx->r[1] = (load32_le(key + 3) >> 2) & 0x3ffff03;
    ctx->r[2] = (load32_le(key + 6) >> 4) & 0x3ffc0ff;
    ctx->r[3] = (load32_le(key + 9) >> 6) & 0x3f03fff;
    ctx->r[4] = (load32_le(key + 12) >> 8) & 0x00fffff;

    ctx->pad[0] = load32_le(key + 16);
    ctx->pad[1] = load32_le(key + 20);
    ctx->pad[2] = load32_le(key + 24);
    ctx->pad[3] = load32_le(key + 28);
}

static void poly1305_blocks(poly1305_ctx *ctx, const uint8_t *m, size_t bytes, uint32_t hibit) {
    uint32_t r0 = ctx->r[0], r1 = ctx->r[1], r2 = ctx->r[2], r3 = ctx->r[3], r4 = ctx->r[4];
    uint32_t s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
    uint32_t h0 = ctx->h[0], h1 = ctx->h[1], h2 = ctx->h[2], h3 = ctx->h[3], h4 = ctx->h[4];

    while (bytes >= 16) {
        h0 += (load32_le(m + 0)) & 0x3ffffff;
        h1 += (load32_le(m + 3) >> 2) & 0x3ffffff;
        h2 += (load32_le(m + 6) >> 4) & 0x3ffffff;
        h3 += (load32_le(m + 9) >> 6) & 0x3ffffff;
        h4 += (load32_le(m + 12) >> 8) | (hibit << 24);

        uint64_t d0 = (uint64_t)h0 * r0 + (uint64_t)h1 * s4 + (uint64_t)h2 * s3 + (uint64_t)h3 * s2 + (uint64_t)h4 * s1;
        uint64_t d1 = (uint64_t)h0 * r1 + (uint64_t)h1 * r0 + (uint64_t)h2 * s4 + (uint64_t)h3 * s3 + (uint64_t)h4 * s2;
        uint64_t d2 = (uint64_t)h0 * r2 + (uint64_t)h1 * r1 + (uint64_t)h2 * r0 + (uint64_t)h3 * s4 + (uint64_t)h4 * s3;
        uint64_t d3 = (uint64_t)h0 * r3 + (uint64_t)h1 * r2 + (uint64_t)h2 * r1 + (uint64_t)h3 * r0 + (uint64_t)h4 * s4;
        uint64_t d4 = (uint64_t)h0 * r4 + (uint64_t)h1 * r3 + (uint64_t)h2 * r2 + (uint64_t)h3 * r1 + (uint64_t)h4 * r0;

        uint32_t c;
        c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x3ffffff; d1 += c;
        c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x3ffffff; d2 += c;
        c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x3ffffff; d3 += c;
        c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x3ffffff; d4 += c;
        c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x3ffffff; h0 += c * 5;
        c = (h0 >> 26); h0 &= 0x3ffffff; h1 += c;

        m += 16;
        bytes -= 16;
    }

    ctx->h[0] = h0; ctx->h[1] = h1; ctx->h[2] = h2; ctx->h[3] = h3; ctx->h[4] = h4;
}

static void poly1305_update(poly1305_ctx *ctx, const uint8_t *m, size_t bytes) {
    if (ctx->leftover) {
        size_t want = 16 - ctx->leftover;
        if (want > bytes) want = bytes;
        memcpy(ctx->buf + ctx->leftover, m, want);
        bytes -= want;
        m += want;
        ctx->leftover += want;
        if (ctx->leftover < 16) return;
        poly1305_blocks(ctx, ctx->buf, 16, 1);
        ctx->leftover = 0;
    }
    if (bytes >= 16) {
        size_t want = bytes & ~(size_t)15;
        poly1305_blocks(ctx, m, want, 1);
        m += want;
        bytes -= want;
    }
    if (bytes) {
        memcpy(ctx->buf, m, bytes);
        ctx->leftover = bytes;
    }
}

static void poly1305_finish(poly1305_ctx *ctx, uint8_t mac[16]) {
    if (ctx->leftover) {
        ctx->buf[ctx->leftover] = 1;
        for (size_t i = ctx->leftover + 1; i < 16; i++) ctx->buf[i] = 0;
        poly1305_blocks(ctx, ctx->buf, 16, 0);
    }

    uint32_t h0 = ctx->h[0], h1 = ctx->h[1], h2 = ctx->h[2], h3 = ctx->h[3], h4 = ctx->h[4];
    uint32_t c;
    c = h1 >> 26; h1 &= 0x3ffffff; h2 += c;
    c = h2 >> 26; h2 &= 0x3ffffff; h3 += c;
    c = h3 >> 26; h3 &= 0x3ffffff; h4 += c;
    c = h4 >> 26; h4 &= 0x3ffffff; h0 += c * 5;
    c = h0 >> 26; h0 &= 0x3ffffff; h1 += c;

    uint32_t g0 = h0 + 5; c = g0 >> 26; g0 &= 0x3ffffff;
    uint32_t g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffff;
    uint32_t g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffff;
    uint32_t g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffff;
    uint32_t g4 = h4 + c - (1U << 26);

    uint32_t mask = (g4 >> 31) - 1;
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0;
    h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3;
    h4 = (h4 & mask) | g4;

    h0 = (h0) | (h1 << 26);
    h1 = (h1 >> 6) | (h2 << 20);
    h2 = (h2 >> 12) | (h3 << 14);
    h3 = (h3 >> 18) | (h4 << 8);

    uint64_t f;
    f = (uint64_t)h0 + ctx->pad[0];                h0 = (uint32_t)f;
    f = (uint64_t)h1 + ctx->pad[1] + (f >> 32);    h1 = (uint32_t)f;
    f = (uint64_t)h2 + ctx->pad[2] + (f >> 32);    h2 = (uint32_t)f;
    f = (uint64_t)h3 + ctx->pad[3] + (f >> 32);    h3 = (uint32_t)f;

    store32_le(mac + 0, h0);
    store32_le(mac + 4, h1);
    store32_le(mac + 8, h2);
    store32_le(mac + 12, h3);
    wg_memzero(ctx, sizeof(*ctx));
}

static void aead_poly1305_mac(uint8_t tag[16], const uint8_t key[32], const uint8_t nonce12[12],
                              const uint8_t *ad, size_t ad_len,
                              const uint8_t *ct, size_t ct_len) {
    uint8_t poly_key[64];
    memset(poly_key, 0, sizeof(poly_key));
    chacha20_xor(poly_key, poly_key, 32, key, nonce12, 0);

    poly1305_ctx pctx;
    poly1305_init(&pctx, poly_key);

    static const uint8_t zeros[16] = {0};
    if (ad_len > 0) {
        poly1305_update(&pctx, ad, ad_len);
        if (ad_len % 16 != 0) poly1305_update(&pctx, zeros, 16 - (ad_len % 16));
    }
    if (ct_len > 0) {
        poly1305_update(&pctx, ct, ct_len);
        if (ct_len % 16 != 0) poly1305_update(&pctx, zeros, 16 - (ct_len % 16));
    }

    uint8_t lens[16];
    store64_le(lens, (uint64_t)ad_len);
    store64_le(lens + 8, (uint64_t)ct_len);
    poly1305_update(&pctx, lens, 16);
    poly1305_finish(&pctx, tag);

    wg_memzero(poly_key, sizeof(poly_key));
}

void wg_aead_encrypt(uint8_t *dst, const uint8_t *src, size_t src_len,
                     const uint8_t *ad, size_t ad_len,
                     uint64_t nonce, const uint8_t key[32]) {
    uint8_t nonce12[12];
    memset(nonce12, 0, 4);
    store64_le(nonce12 + 4, nonce);

    if (src_len > 0) {
        chacha20_xor(dst, src, src_len, key, nonce12, 1);
    }
    aead_poly1305_mac(dst + src_len, key, nonce12, ad, ad_len, dst, src_len);
}

int wg_aead_decrypt(uint8_t *dst, const uint8_t *src, size_t src_len,
                    const uint8_t *ad, size_t ad_len,
                    uint64_t nonce, const uint8_t key[32]) {
    if (src_len < 16) return -1;
    size_t ct_len = src_len - 16;

    uint8_t nonce12[12];
    memset(nonce12, 0, 4);
    store64_le(nonce12 + 4, nonce);

    uint8_t tag[16];
    aead_poly1305_mac(tag, key, nonce12, ad, ad_len, src, ct_len);
    if (wg_timingsafe_bcmp(tag, src + ct_len, 16) != 0) {
        wg_memzero(tag, sizeof(tag));
        return -1;
    }
    if (ct_len > 0) {
        chacha20_xor(dst, src, ct_len, key, nonce12, 1);
    }
    wg_memzero(tag, sizeof(tag));
    return 0;
}

void wg_xaead_encrypt(uint8_t *dst, const uint8_t *src, size_t src_len,
                      const uint8_t *ad, size_t ad_len,
                      const uint8_t nonce[24], const uint8_t key[32]) {
    uint8_t subkey[32];
    uint8_t nonce12[12];
    hchacha20(subkey, key, nonce);
    memset(nonce12, 0, 4);
    memcpy(nonce12 + 4, nonce + 16, 8);

    if (src_len > 0) {
        chacha20_xor(dst, src, src_len, subkey, nonce12, 1);
    }
    aead_poly1305_mac(dst + src_len, subkey, nonce12, ad, ad_len, dst, src_len);
    wg_memzero(subkey, sizeof(subkey));
}

int wg_xaead_decrypt(uint8_t *dst, const uint8_t *src, size_t src_len,
                     const uint8_t *ad, size_t ad_len,
                     const uint8_t nonce[24], const uint8_t key[32]) {
    if (src_len < 16) return -1;
    size_t ct_len = src_len - 16;

    uint8_t subkey[32];
    uint8_t nonce12[12];
    hchacha20(subkey, key, nonce);
    memset(nonce12, 0, 4);
    memcpy(nonce12 + 4, nonce + 16, 8);

    uint8_t tag[16];
    aead_poly1305_mac(tag, subkey, nonce12, ad, ad_len, src, ct_len);
    if (wg_timingsafe_bcmp(tag, src + ct_len, 16) != 0) {
        wg_memzero(subkey, sizeof(subkey));
        wg_memzero(tag, sizeof(tag));
        return -1;
    }
    if (ct_len > 0) {
        chacha20_xor(dst, src, ct_len, subkey, nonce12, 1);
    }
    wg_memzero(subkey, sizeof(subkey));
    wg_memzero(tag, sizeof(tag));
    return 0;
}

/* ========================================================================= */
/* TAI64N                                                                    */
/* ========================================================================= */

void wg_tai64n_now(uint8_t out[12]) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    uint64_t secs = (uint64_t)tv.tv_sec + 4611686018427387914ULL; /* 2^62 + 10 */
    uint32_t nsec = (uint32_t)tv.tv_usec * 1000U;

    /* Big-endian 64-bit seconds + 32-bit nanoseconds */
    for (int i = 0; i < 8; i++) {
        out[i] = (uint8_t)((secs >> (56 - i * 8)) & 0xff);
    }
    out[8]  = (uint8_t)((nsec >> 24) & 0xff);
    out[9]  = (uint8_t)((nsec >> 16) & 0xff);
    out[10] = (uint8_t)((nsec >> 8) & 0xff);
    out[11] = (uint8_t)(nsec & 0xff);
}
