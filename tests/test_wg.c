#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "../core/wg_crypto.h"
#include "../core/wg_protocol.h"
#include "../core/wg_config.h"

static void test_blake2s(void) {
    /* RFC 7693 Appendix B: BLAKE2s-256("") */
    static const uint8_t expected_empty[32] = {
        0x69, 0x21, 0x7a, 0x30, 0x79, 0x90, 0x80, 0x94,
        0xe1, 0x11, 0x21, 0xd0, 0x42, 0x35, 0x4a, 0x7c,
        0x1f, 0x55, 0xb6, 0x48, 0x2c, 0xa1, 0xa5, 0x1e,
        0x1b, 0x25, 0x0d, 0xfd, 0x1e, 0xd0, 0xee, 0xf9
    };
    uint8_t out[32];
    wg_blake2s(out, 32, NULL, 0, NULL, 0);
    assert(memcmp(out, expected_empty, 32) == 0);

    /* BLAKE2s-256("abc") */
    static const uint8_t expected_abc[32] = {
        0x50, 0x8c, 0x5e, 0x8c, 0x32, 0x7c, 0x14, 0xe2,
        0xe1, 0xa7, 0x2b, 0xa3, 0x4e, 0xeb, 0x45, 0x2f,
        0x37, 0x45, 0x8b, 0x20, 0x9e, 0xd6, 0x3a, 0x29,
        0x4d, 0x99, 0x9b, 0x4c, 0x86, 0x67, 0x59, 0x82
    };
    wg_blake2s(out, 32, NULL, 0, (const uint8_t *)"abc", 3);
    assert(memcmp(out, expected_abc, 32) == 0);
    printf("[PASS] BLAKE2s-256 RFC 7693\n");
}

static void test_x25519(void) {
    /* RFC 7748 Section 6.1 */
    static const uint8_t alice_priv[32] = {
        0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d,
        0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66, 0x45,
        0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a,
        0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a
    };
    static const uint8_t alice_pub_expected[32] = {
        0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54,
        0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e, 0xf7, 0x5a,
        0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4,
        0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b, 0x4e, 0x6a
    };
    uint8_t alice_pub[32];
    wg_x25519_base(alice_pub, alice_priv);
    assert(memcmp(alice_pub, alice_pub_expected, 32) == 0);
    printf("[PASS] X25519 RFC 7748\n");
}

static void test_aead(void) {
    static const uint8_t key[32] = {
        0x80,0x81,0x82,0x83,0x84,0x85,0x86,0x87,
        0x88,0x89,0x8a,0x8b,0x8c,0x8d,0x8e,0x8f,
        0x90,0x91,0x92,0x93,0x94,0x95,0x96,0x97,
        0x98,0x99,0x9a,0x9b,0x9c,0x9d,0x9e,0x9f
    };
    const uint8_t pt[] = "Hello WireGuard on iPad 3 iOS 9.3.6!";
    const uint8_t ad[] = "AAD";
    uint8_t ct[sizeof(pt) + 16];
    uint8_t dec[sizeof(pt)];

    wg_aead_encrypt(ct, pt, sizeof(pt), ad, sizeof(ad), 42, key);
    assert(wg_aead_decrypt(dec, ct, sizeof(ct), ad, sizeof(ad), 42, key) == 0);
    assert(memcmp(dec, pt, sizeof(pt)) == 0);

    /* Tamper test */
    ct[0] ^= 1;
    assert(wg_aead_decrypt(dec, ct, sizeof(ct), ad, sizeof(ad), 42, key) != 0);
    printf("[PASS] ChaCha20-Poly1305 AEAD\n");
}

static void test_handshake_and_transport(void) {
    uint8_t init_priv[32], init_pub[32];
    uint8_t resp_priv[32], resp_pub[32];
    uint8_t psk[32];

    assert(wg_random_bytes(init_priv, 32) == 0);
    assert(wg_random_bytes(resp_priv, 32) == 0);
    assert(wg_random_bytes(psk, 32) == 0);
    wg_x25519_base(init_pub, init_priv);
    wg_x25519_base(resp_pub, resp_priv);

    wg_ctx_t initiator, responder;
    wg_ctx_init(&initiator, init_priv, resp_pub, psk);
    wg_ctx_init(&responder, resp_priv, init_pub, psk);

    uint8_t msg1[WG_HANDSHAKE_INIT_LEN];
    uint8_t msg2[WG_HANDSHAKE_RESP_LEN];

    assert(wg_create_initiation(&initiator, msg1, 1000) == 0);
    assert(wg_responder_consume_initiation(&responder, msg1, sizeof(msg1), msg2, 1000) == 0);
    assert(wg_consume_response(&initiator, msg2, sizeof(msg2), 1000) == 0);

    /* Simulated IPv4 packet (20-byte header + 8-byte payload = 28 bytes) */
    uint8_t ip_pkt[28] = {
        0x45, 0x00, 0x00, 28,  0x00, 0x01, 0x00, 0x00,
        64,   17,   0x00, 0x00, 10,   0,    0,    2,
        10,   0,    0,    1,   'p',  'i',  'n',  'g', 't', 'e', 's', 't'
    };
    uint8_t wire[128], out_ip[128];

    int wire_len = wg_encrypt_transport(&initiator, ip_pkt, sizeof(ip_pkt), wire, sizeof(wire), 1001);
    assert(wire_len > 0);

    int dec_len = wg_decrypt_transport(&responder, wire, (size_t)wire_len, out_ip, sizeof(out_ip), 1001);
    assert(dec_len == (int)sizeof(ip_pkt));
    assert(memcmp(out_ip, ip_pkt, sizeof(ip_pkt)) == 0);

    /* Replay must be rejected */
    assert(wg_decrypt_transport(&responder, wire, (size_t)wire_len, out_ip, sizeof(out_ip), 1001) < 0);

    /* Keepalive (0-byte packet) */
    wire_len = wg_encrypt_transport(&responder, NULL, 0, wire, sizeof(wire), 1002);
    assert(wire_len == 32);
    assert(wg_decrypt_transport(&initiator, wire, (size_t)wire_len, out_ip, sizeof(out_ip), 1002) == 0);

    wg_ctx_free(&initiator);
    wg_ctx_free(&responder);
    printf("[PASS] Noise_IKpsk2 Handshake + Transport + Anti-Replay + Keepalive\n");
}

static void test_config_parse(void) {
    const char *sample =
        "[Interface]\n"
        "PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
        "Address = 10.66.66.2/32, fd42:42:42::2/64\n"
        "DNS = 1.1.1.1, 8.8.8.8\n"
        "MTU = 1380\n"
        "\n"
        "[Peer]\n"
        "PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n"
        "Endpoint = vpn.example.com:51820\n"
        "AllowedIPs = 0.0.0.0/0, ::/0\n"
        "PersistentKeepalive = 25\n";

    wg_config_t cfg;
    char err[128];
    assert(wg_config_parse(sample, &cfg, err, sizeof(err)) == 0);
    assert(strcmp(cfg.address_v4, "10.66.66.2") == 0);
    assert(cfg.address_v4_prefix == 32);
    assert(cfg.dns_count == 2);
    assert(strcmp(cfg.dns[0], "1.1.1.1") == 0);
    assert(cfg.mtu == 1380);
    assert(strcmp(cfg.endpoint_host, "vpn.example.com") == 0);
    assert(cfg.endpoint_port == 51820);
    assert(cfg.allowed_ips_count == 1);
    assert(cfg.persistent_keepalive == 25);
    printf("[PASS] wg-quick .conf parser\n");
}

int main(void) {
    test_blake2s();
    test_x25519();
    test_aead();
    test_handshake_and_transport();
    test_config_parse();
    printf("ALL TESTS PASSED\n");
    return 0;
}
