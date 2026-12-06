#ifndef WG_CONFIG_H
#define WG_CONFIG_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define WG_MAX_DNS 4
#define WG_MAX_ALLOWED_IPS 16

typedef struct {
    char ip[46];
    int prefix_len;
} wg_cidr_t;

typedef struct {
    uint8_t private_key[32];
    uint8_t peer_public_key[32];
    uint8_t preshared_key[32];
    int has_preshared_key;

    char address_v4[46];
    int address_v4_prefix;

    char dns[WG_MAX_DNS][64];
    int dns_count;

    char endpoint_host[256];
    uint16_t endpoint_port;

    wg_cidr_t allowed_ips[WG_MAX_ALLOWED_IPS];
    int allowed_ips_count;

    int mtu;
    int persistent_keepalive;
} wg_config_t;

/* Decode standard Base64 string into 32-byte key. Returns 0 on success. */
int wg_base64_decode_key(const char *b64, uint8_t out[32]);

/* Parse wg-quick .conf text into wg_config_t. Returns 0 on success, -1 on error. */
int wg_config_parse(const char *conf_text, wg_config_t *cfg, char *err_buf, size_t err_cap);

#ifdef __cplusplus
}
#endif

#endif /* WG_CONFIG_H */
