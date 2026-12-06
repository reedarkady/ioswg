#include "wg_protocol.h"
#include "wg_crypto.h"
#include <string.h>

static const uint8_t WG_CONSTRUCTION[37] = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
static const uint8_t WG_IDENTIFIER[34]   = "WireGuard v1 zx2c4 Jason@zx2c4.com";
static const uint8_t WG_LABEL_MAC1[8]    = "mac1----";
static const uint8_t WG_LABEL_COOKIE[8]  = "cookie--";

static inline uint32_t load32_le(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline uint64_t load64_le(const uint8_t *p) {
    return (uint64_t)load32_le(p) | ((uint64_t)load32_le(p + 4) << 32);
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

static void mix_hash(uint8_t hash[32], const uint8_t *data, size_t len) {
    wg_blake2s_ctx b2;
    wg_blake2s_init(&b2, 32, NULL, 0);
    wg_blake2s_update(&b2, hash, 32);
    if (len > 0) wg_blake2s_update(&b2, data, len);
    wg_blake2s_final(&b2, hash);
}

static void compute_mac1(uint8_t mac1[16], const uint8_t peer_pub[32], const uint8_t *msg, size_t msg_len) {
    uint8_t key[32];
    wg_blake2s_ctx b2;
    wg_blake2s_init(&b2, 32, NULL, 0);
    wg_blake2s_update(&b2, WG_LABEL_MAC1, sizeof(WG_LABEL_MAC1));
    wg_blake2s_update(&b2, peer_pub, 32);
    wg_blake2s_final(&b2, key);

    wg_blake2s(mac1, 16, key, 32, msg, msg_len);
    wg_memzero(key, sizeof(key));
}

static void compute_cookie_key(uint8_t key[32], const uint8_t pub[32]) {
    wg_blake2s_ctx b2;
    wg_blake2s_init(&b2, 32, NULL, 0);
    wg_blake2s_update(&b2, WG_LABEL_COOKIE, sizeof(WG_LABEL_COOKIE));
    wg_blake2s_update(&b2, pub, 32);
    wg_blake2s_final(&b2, key);
}

static void init_noise_prologue(uint8_t ck[32], uint8_t hash[32], const uint8_t responder_pub[32]) {
    wg_blake2s(ck, 32, NULL, 0, WG_CONSTRUCTION, sizeof(WG_CONSTRUCTION));

    wg_blake2s_ctx b2;
    wg_blake2s_init(&b2, 32, NULL, 0);
    wg_blake2s_update(&b2, ck, 32);
    wg_blake2s_update(&b2, WG_IDENTIFIER, sizeof(WG_IDENTIFIER));
    wg_blake2s_final(&b2, hash);

    mix_hash(hash, responder_pub, 32);
}

void wg_ctx_init(wg_ctx_t *ctx,
                 const uint8_t static_priv[32],
                 const uint8_t peer_pub[32],
                 const uint8_t psk[32]) {
    memset(ctx, 0, sizeof(*ctx));
    memcpy(ctx->static_priv, static_priv, 32);
    wg_x25519_base(ctx->static_pub, ctx->static_priv);
    memcpy(ctx->peer_pub, peer_pub, 32);
    if (psk != NULL) {
        memcpy(ctx->psk, psk, 32);
    }
}

void wg_ctx_free(wg_ctx_t *ctx) {
    wg_memzero(ctx, sizeof(*ctx));
}

int wg_create_initiation(wg_ctx_t *ctx, uint8_t out[WG_HANDSHAKE_INIT_LEN], uint64_t now_sec) {
    uint8_t ck[32], hash[32], key[32], dh[32], ts[12];

    init_noise_prologue(ck, hash, ctx->peer_pub);

    if (wg_random_bytes(ctx->hs_ephemeral_priv, 32) != 0) return -1;
    if (wg_random_bytes(&ctx->hs_local_index, 4) != 0) return -1;
    if (ctx->hs_local_index == 0) ctx->hs_local_index = 1;

    wg_x25519_base(ctx->hs_ephemeral_pub, ctx->hs_ephemeral_priv);

    /* Type & sender_index */
    store32_le(out + 0, WG_MSG_INITIATION);
    store32_le(out + 4, ctx->hs_local_index);

    /* Ephemeral */
    memcpy(out + 8, ctx->hs_ephemeral_pub, 32);
    mix_hash(hash, ctx->hs_ephemeral_pub, 32);
    wg_kdf1(ck, ck, ctx->hs_ephemeral_pub, 32);

    /* DH(Epriv_i, Spub_r) */
    wg_x25519(dh, ctx->hs_ephemeral_priv, ctx->peer_pub);
    wg_kdf2(ck, key, ck, dh, 32);
    wg_aead_encrypt(out + 40, ctx->static_pub, 32, hash, 32, 0, key);
    mix_hash(hash, out + 40, 48);

    /* DH(Spriv_i, Spub_r) */
    wg_x25519(dh, ctx->static_priv, ctx->peer_pub);
    wg_kdf2(ck, key, ck, dh, 32);
    wg_tai64n_now(ts);
    wg_aead_encrypt(out + 88, ts, 12, hash, 32, 0, key);
    mix_hash(hash, out + 88, 28);

    /* MAC1 */
    compute_mac1(out + 116, ctx->peer_pub, out, 116);
    memcpy(ctx->last_mac1, out + 116, 16);

    /* MAC2 */
    if (ctx->has_cookie && now_sec < ctx->cookie_expires_at) {
        wg_blake2s(out + 132, 16, ctx->cookie, 16, out, 132);
    } else {
        memset(out + 132, 0, 16);
    }

    memcpy(ctx->hs_chaining_key, ck, 32);
    memcpy(ctx->hs_hash, hash, 32);
    ctx->last_handshake_sent = now_sec;
    ctx->handshake_in_progress = 1;

    wg_memzero(ck, sizeof(ck));
    wg_memzero(hash, sizeof(hash));
    wg_memzero(key, sizeof(key));
    wg_memzero(dh, sizeof(dh));
    wg_memzero(ts, sizeof(ts));
    return 0;
}

int wg_consume_response(wg_ctx_t *ctx, const uint8_t *in, size_t in_len, uint64_t now_sec) {
    if (!ctx->handshake_in_progress || in_len != WG_HANDSHAKE_RESP_LEN) return -1;
    if (load32_le(in + 0) != WG_MSG_RESPONSE) return -1;

    uint32_t remote_idx = load32_le(in + 4);
    uint32_t local_idx  = load32_le(in + 8);
    if (local_idx != ctx->hs_local_index) return -1;

    /* Verify MAC1 */
    uint8_t expected_mac1[16];
    compute_mac1(expected_mac1, ctx->static_pub, in, 60);
    if (wg_timingsafe_bcmp(expected_mac1, in + 60, 16) != 0) return -1;

    uint8_t ck[32], hash[32], dh[32], tau[32], key[32];
    memcpy(ck, ctx->hs_chaining_key, 32);
    memcpy(hash, ctx->hs_hash, 32);

    const uint8_t *epub_r = in + 12;
    mix_hash(hash, epub_r, 32);
    wg_kdf1(ck, ck, epub_r, 32);

    /* DH(Epriv_i, Epub_r) */
    wg_x25519(dh, ctx->hs_ephemeral_priv, epub_r);
    wg_kdf1(ck, ck, dh, 32);

    /* DH(Spriv_i, Epub_r) */
    wg_x25519(dh, ctx->static_priv, epub_r);
    wg_kdf1(ck, ck, dh, 32);

    /* PSK */
    wg_kdf3(ck, tau, key, ck, ctx->psk, 32);
    mix_hash(hash, tau, 32);

    /* Decrypt empty payload (16-byte tag) */
    if (wg_aead_decrypt(NULL, in + 44, 16, hash, 32, 0, key) != 0) {
        wg_memzero(ck, sizeof(ck));
        wg_memzero(hash, sizeof(hash));
        wg_memzero(dh, sizeof(dh));
        wg_memzero(tau, sizeof(tau));
        wg_memzero(key, sizeof(key));
        return -1;
    }
    mix_hash(hash, in + 44, 16);

    /* Derive transport keys: send_key = T1, recv_key = T2 */
    wg_session_t new_sess;
    memset(&new_sess, 0, sizeof(new_sess));
    wg_kdf2(new_sess.send_key, new_sess.recv_key, ck, NULL, 0);
    new_sess.local_index = ctx->hs_local_index;
    new_sess.remote_index = remote_idx;
    new_sess.created_at = now_sec;
    new_sess.valid = 1;

    /* Rotate sessions */
    ctx->previous = ctx->current;
    ctx->current = new_sess;
    ctx->handshake_in_progress = 0;
    ctx->last_received_packet = now_sec;

    wg_memzero(ctx->hs_ephemeral_priv, 32);
    wg_memzero(ctx->hs_chaining_key, 32);
    wg_memzero(ctx->hs_hash, 32);
    wg_memzero(ck, sizeof(ck));
    wg_memzero(hash, sizeof(hash));
    wg_memzero(dh, sizeof(dh));
    wg_memzero(tau, sizeof(tau));
    wg_memzero(key, sizeof(key));
    return 0;
}

int wg_consume_cookie(wg_ctx_t *ctx, const uint8_t *in, size_t in_len, uint64_t now_sec) {
    if (in_len != WG_COOKIE_REPLY_LEN) return -1;
    if (load32_le(in + 0) != WG_MSG_COOKIE) return -1;
    if (load32_le(in + 4) != ctx->hs_local_index) return -1;

    uint8_t key[32], cookie[16];
    compute_cookie_key(key, ctx->peer_pub);
    if (wg_xaead_decrypt(cookie, in + 32, 32, ctx->last_mac1, 16, in + 8, key) != 0) {
        wg_memzero(key, sizeof(key));
        return -1;
    }
    memcpy(ctx->cookie, cookie, 16);
    ctx->cookie_expires_at = now_sec + 120;
    ctx->has_cookie = 1;

    wg_memzero(key, sizeof(key));
    wg_memzero(cookie, sizeof(cookie));
    return 0;
}

int wg_encrypt_transport(wg_ctx_t *ctx,
                         const uint8_t *ip_pkt, size_t ip_len,
                         uint8_t *out, size_t out_cap,
                         uint64_t now_sec) {
    if (!ctx->current.valid) return -1;
    if (now_sec - ctx->current.created_at >= WG_REJECT_AFTER_TIME) return -1;

    /* Pad to 16-byte boundary (0 bytes stays 0 for keepalive) */
    size_t padded_len = (ip_len + 15) & ~(size_t)15;
    size_t total_len = WG_TRANSPORT_HDR_LEN + padded_len + WG_AEAD_TAG_LEN;
    if (out_cap < total_len) return -1;

    uint8_t tmp_plain[2048];
    if (padded_len > sizeof(tmp_plain)) return -1;
    if (ip_len > 0) memcpy(tmp_plain, ip_pkt, ip_len);
    if (padded_len > ip_len) memset(tmp_plain + ip_len, 0, padded_len - ip_len);

    uint64_t counter = ctx->current.send_counter++;
    store32_le(out + 0, WG_MSG_TRANSPORT);
    store32_le(out + 4, ctx->current.remote_index);
    store64_le(out + 8, counter);

    wg_aead_encrypt(out + WG_TRANSPORT_HDR_LEN, tmp_plain, padded_len, NULL, 0,
                    counter, ctx->current.send_key);

    ctx->last_sent_packet = now_sec;
    wg_memzero(tmp_plain, padded_len);
    return (int)total_len;
}

static int replay_check_and_update(wg_session_t *s, uint64_t counter) {
    if (s->recv_bitmap == 0 && s->recv_max_counter == 0 && counter == 0) {
        s->recv_bitmap = 1ULL;
        return 0;
    }
    if (counter > s->recv_max_counter) {
        uint64_t shift = counter - s->recv_max_counter;
        if (shift >= 64) {
            s->recv_bitmap = 1ULL;
        } else {
            s->recv_bitmap = (s->recv_bitmap << shift) | 1ULL;
        }
        s->recv_max_counter = counter;
        return 0;
    }
    uint64_t diff = s->recv_max_counter - counter;
    if (diff >= 64) return -1; /* Too old */
    if ((s->recv_bitmap >> diff) & 1ULL) return -1; /* Replay */
    s->recv_bitmap |= (1ULL << diff);
    return 0;
}

static int try_decrypt_with_session(wg_session_t *s,
                                    const uint8_t *in, size_t in_len,
                                    uint8_t *out, size_t out_cap,
                                    uint64_t now_sec) {
    if (!s->valid) return -1;
    if (now_sec - s->created_at >= WG_REJECT_AFTER_TIME) return -1;

    uint32_t receiver_idx = load32_le(in + 4);
    if (receiver_idx != s->local_index) return -1;

    uint64_t counter = load64_le(in + 8);
    size_t ct_len = in_len - WG_TRANSPORT_HDR_LEN;
    if (ct_len < WG_AEAD_TAG_LEN) return -1;
    size_t pt_len = ct_len - WG_AEAD_TAG_LEN;
    if (out_cap < pt_len) return -1;

    /* Check replay window without mutating first */
    if (s->recv_bitmap != 0 || s->recv_max_counter != 0 || counter != 0) {
        if (counter <= s->recv_max_counter) {
            uint64_t diff = s->recv_max_counter - counter;
            if (diff >= 64 || ((s->recv_bitmap >> diff) & 1ULL)) return -1;
        }
    }

    if (wg_aead_decrypt(out, in + WG_TRANSPORT_HDR_LEN, ct_len, NULL, 0,
                        counter, s->recv_key) != 0) {
        return -1;
    }

    replay_check_and_update(s, counter);

    if (pt_len == 0) return 0; /* Keepalive */

    /* Strip WireGuard padding based on IPv4/IPv6 header length */
    uint8_t version = (out[0] >> 4) & 0x0f;
    if (version == 4 && pt_len >= 20) {
        uint16_t ip_total = ((uint16_t)out[2] << 8) | out[3];
        if (ip_total >= 20 && ip_total <= pt_len) return (int)ip_total;
    } else if (version == 6 && pt_len >= 40) {
        uint16_t payload_len = ((uint16_t)out[4] << 8) | out[5];
        if ((size_t)(40 + payload_len) <= pt_len) return (int)(40 + payload_len);
    }
    return (int)pt_len;
}

int wg_decrypt_transport(wg_ctx_t *ctx,
                         const uint8_t *in, size_t in_len,
                         uint8_t *out, size_t out_cap,
                         uint64_t now_sec) {
    if (in_len < WG_TRANSPORT_HDR_LEN + WG_AEAD_TAG_LEN) return -1;
    if (load32_le(in + 0) != WG_MSG_TRANSPORT) return -1;

    int ret = try_decrypt_with_session(&ctx->current, in, in_len, out, out_cap, now_sec);
    if (ret >= 0) {
        ctx->last_received_packet = now_sec;
        return ret;
    }
    ret = try_decrypt_with_session(&ctx->previous, in, in_len, out, out_cap, now_sec);
    if (ret >= 0) {
        ctx->last_received_packet = now_sec;
        return ret;
    }
    return -1;
}

int wg_responder_consume_initiation(wg_ctx_t *resp,
                                    const uint8_t *in, size_t in_len,
                                    uint8_t out_resp[WG_HANDSHAKE_RESP_LEN],
                                    uint64_t now_sec) {
    if (in_len != WG_HANDSHAKE_INIT_LEN) return -1;
    if (load32_le(in + 0) != WG_MSG_INITIATION) return -1;

    uint8_t expected_mac1[16];
    compute_mac1(expected_mac1, resp->static_pub, in, 116);
    if (wg_timingsafe_bcmp(expected_mac1, in + 116, 16) != 0) return -1;

    uint32_t sender_idx = load32_le(in + 4);
    const uint8_t *epub_i = in + 8;

    uint8_t ck[32], hash[32], dh[32], key[32], spub_i[32], ts[12];
    init_noise_prologue(ck, hash, resp->static_pub);
    mix_hash(hash, epub_i, 32);
    wg_kdf1(ck, ck, epub_i, 32);

    wg_x25519(dh, resp->static_priv, epub_i);
    wg_kdf2(ck, key, ck, dh, 32);
    if (wg_aead_decrypt(spub_i, in + 40, 48, hash, 32, 0, key) != 0) return -1;
    if (wg_timingsafe_bcmp(spub_i, resp->peer_pub, 32) != 0) return -1;
    mix_hash(hash, in + 40, 48);

    wg_x25519(dh, resp->static_priv, spub_i);
    wg_kdf2(ck, key, ck, dh, 32);
    if (wg_aead_decrypt(ts, in + 88, 28, hash, 32, 0, key) != 0) return -1;
    mix_hash(hash, in + 88, 28);

    /* Build Type 2 response */
    uint8_t epriv_r[32], epub_r[32], tau[32];
    uint32_t local_idx = 0;
    if (wg_random_bytes(epriv_r, 32) != 0) return -1;
    if (wg_random_bytes(&local_idx, 4) != 0) return -1;
    if (local_idx == 0) local_idx = 2;
    wg_x25519_base(epub_r, epriv_r);

    store32_le(out_resp + 0, WG_MSG_RESPONSE);
    store32_le(out_resp + 4, local_idx);
    store32_le(out_resp + 8, sender_idx);
    memcpy(out_resp + 12, epub_r, 32);

    mix_hash(hash, epub_r, 32);
    wg_kdf1(ck, ck, epub_r, 32);

    wg_x25519(dh, epriv_r, epub_i);
    wg_kdf1(ck, ck, dh, 32);

    wg_x25519(dh, epriv_r, spub_i);
    wg_kdf1(ck, ck, dh, 32);

    wg_kdf3(ck, tau, key, ck, resp->psk, 32);
    mix_hash(hash, tau, 32);
    wg_aead_encrypt(out_resp + 44, NULL, 0, hash, 32, 0, key);
    mix_hash(hash, out_resp + 44, 16);

    compute_mac1(out_resp + 60, spub_i, out_resp, 60);
    memset(out_resp + 76, 0, 16);

    /* Note: for responder, T1 = recv_key, T2 = send_key */
    wg_session_t new_sess;
    memset(&new_sess, 0, sizeof(new_sess));
    wg_kdf2(new_sess.recv_key, new_sess.send_key, ck, NULL, 0);
    new_sess.local_index = local_idx;
    new_sess.remote_index = sender_idx;
    new_sess.created_at = now_sec;
    new_sess.valid = 1;
    resp->previous = resp->current;
    resp->current = new_sess;

    wg_memzero(ck, sizeof(ck));
    wg_memzero(hash, sizeof(hash));
    wg_memzero(dh, sizeof(dh));
    wg_memzero(key, sizeof(key));
    wg_memzero(epriv_r, sizeof(epriv_r));
    wg_memzero(tau, sizeof(tau));
    return 0;
}
