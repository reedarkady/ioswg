#ifndef WG_PROTOCOL_H
#define WG_PROTOCOL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define WG_KEY_LEN 32
#define WG_HANDSHAKE_INIT_LEN 148
#define WG_HANDSHAKE_RESP_LEN 92
#define WG_COOKIE_REPLY_LEN 64
#define WG_TRANSPORT_HDR_LEN 16
#define WG_AEAD_TAG_LEN 16

#define WG_MSG_INITIATION 1
#define WG_MSG_RESPONSE   2
#define WG_MSG_COOKIE     3
#define WG_MSG_TRANSPORT  4

#define WG_REKEY_AFTER_TIME  120
#define WG_REJECT_AFTER_TIME 180
#define WG_REKEY_TIMEOUT     5

typedef struct {
    uint8_t send_key[32];
    uint8_t recv_key[32];
    uint32_t local_index;
    uint32_t remote_index;
    uint64_t send_counter;
    uint64_t recv_max_counter;
    uint64_t recv_bitmap;
    uint64_t created_at;
    int valid;
} wg_session_t;

typedef struct {
    /* Static configuration */
    uint8_t static_priv[32];
    uint8_t static_pub[32];
    uint8_t peer_pub[32];
    uint8_t psk[32];

    /* Handshake state */
    uint8_t hs_chaining_key[32];
    uint8_t hs_hash[32];
    uint8_t hs_ephemeral_priv[32];
    uint8_t hs_ephemeral_pub[32];
    uint32_t hs_local_index;
    uint8_t last_mac1[16];
    uint64_t last_handshake_sent;
    int handshake_in_progress;

    /* Cookie state */
    uint8_t cookie[16];
    uint64_t cookie_expires_at;
    int has_cookie;

    /* Active and previous sessions */
    wg_session_t current;
    wg_session_t previous;

    /* Timestamps */
    uint64_t last_sent_packet;
    uint64_t last_received_packet;
} wg_ctx_t;

void wg_ctx_init(wg_ctx_t *ctx,
                 const uint8_t static_priv[32],
                 const uint8_t peer_pub[32],
                 const uint8_t psk[32] /* NULL if unused */);

void wg_ctx_free(wg_ctx_t *ctx);

/* Build Type 1 Handshake Initiation (out must be >= 148 bytes) */
int wg_create_initiation(wg_ctx_t *ctx, uint8_t out[WG_HANDSHAKE_INIT_LEN], uint64_t now_sec);

/* Process Type 2 Handshake Response (in_len == 92) */
int wg_consume_response(wg_ctx_t *ctx, const uint8_t *in, size_t in_len, uint64_t now_sec);

/* Process Type 3 Cookie Reply (in_len == 64) */
int wg_consume_cookie(wg_ctx_t *ctx, const uint8_t *in, size_t in_len, uint64_t now_sec);

/* Encrypt IP packet (or 0-byte keepalive) into Type 4 Transport packet.
 * out buffer must be at least (in_len + 15 + 32) bytes.
 * Returns total output length or -1 on error (e.g. no active session). */
int wg_encrypt_transport(wg_ctx_t *ctx,
                         const uint8_t *ip_pkt, size_t ip_len,
                         uint8_t *out, size_t out_cap,
                         uint64_t now_sec);

/* Decrypt Type 4 Transport packet into IP packet (strips WireGuard padding).
 * Returns decrypted IP packet length (>= 0, 0 == keepalive), or -1 on error/replay. */
int wg_decrypt_transport(wg_ctx_t *ctx,
                         const uint8_t *in, size_t in_len,
                         uint8_t *out, size_t out_cap,
                         uint64_t now_sec);

/* Optional responder helpers (used for unit-testing full handshake in-memory) */
int wg_responder_consume_initiation(wg_ctx_t *resp,
                                    const uint8_t *in, size_t in_len,
                                    uint8_t out_resp[WG_HANDSHAKE_RESP_LEN],
                                    uint64_t now_sec);

#ifdef __cplusplus
}
#endif

#endif /* WG_PROTOCOL_H */
