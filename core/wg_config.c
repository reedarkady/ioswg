#include "wg_config.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int b64_val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

int wg_base64_decode_key(const char *b64, uint8_t out[32]) {
    if (!b64) return -1;
    while (*b64 && isspace((unsigned char)*b64)) b64++;
    size_t len = strlen(b64);
    while (len > 0 && isspace((unsigned char)b64[len - 1])) len--;
    if (len != 44 || b64[43] != '=') return -1;

    uint8_t buf[33];
    size_t j = 0;
    for (size_t i = 0; i < 44; i += 4) {
        int a = b64_val(b64[i]);
        int b = b64_val(b64[i + 1]);
        int c = (b64[i + 2] == '=') ? 0 : b64_val(b64[i + 2]);
        int d = (b64[i + 3] == '=') ? 0 : b64_val(b64[i + 3]);
        if (a < 0 || b < 0 || c < 0 || d < 0) return -1;
        uint32_t triple = ((uint32_t)a << 18) | ((uint32_t)b << 12) | ((uint32_t)c << 6) | (uint32_t)d;
        buf[j++] = (uint8_t)((triple >> 16) & 0xff);
        if (b64[i + 2] != '=') buf[j++] = (uint8_t)((triple >> 8) & 0xff);
        if (b64[i + 3] != '=') buf[j++] = (uint8_t)(triple & 0xff);
    }
    if (j != 32) return -1;
    memcpy(out, buf, 32);
    return 0;
}

static char *trim(char *s) {
    while (*s && isspace((unsigned char)*s)) s++;
    size_t len = strlen(s);
    while (len > 0 && isspace((unsigned char)s[len - 1])) {
        s[--len] = '\0';
    }
    return s;
}

static int parse_cidr(const char *s, wg_cidr_t *out) {
    char tmp[64];
    snprintf(tmp, sizeof(tmp), "%s", s);
    char *slash = strchr(tmp, '/');
    if (slash) {
        *slash = '\0';
        out->prefix_len = atoi(slash + 1);
    } else {
        out->prefix_len = 32;
    }
    snprintf(out->ip, sizeof(out->ip), "%s", trim(tmp));
    return (out->ip[0] != '\0') ? 0 : -1;
}

int wg_config_parse(const char *conf_text, wg_config_t *cfg, char *err_buf, size_t err_cap) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->mtu = 1420;
    cfg->persistent_keepalive = 25;

    int has_priv = 0, has_pub = 0, has_addr = 0, has_ep = 0;
    int section = 0; /* 1 = Interface, 2 = Peer */

    const char *p = conf_text;
    char line[512];
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t l = nl ? (size_t)(nl - p) : strlen(p);
        if (l >= sizeof(line)) l = sizeof(line) - 1;
        memcpy(line, p, l);
        line[l] = '\0';
        p = nl ? (nl + 1) : (p + l);

        char *hash = strchr(line, '#');
        if (hash) *hash = '\0';
        char *semi = strchr(line, ';');
        if (semi) *semi = '\0';

        char *t = trim(line);
        if (*t == '\0') continue;

        if (*t == '[') {
            if (strncmp(t, "[Interface]", 11) == 0) section = 1;
            else if (strncmp(t, "[Peer]", 6) == 0) section = 2;
            else section = 0;
            continue;
        }

        char *eq = strchr(t, '=');
        if (!eq) continue;
        *eq = '\0';
        char *key = trim(t);
        char *val = trim(eq + 1);

        if (section == 1) {
            if (strcmp(key, "PrivateKey") == 0) {
                if (wg_base64_decode_key(val, cfg->private_key) != 0) {
                    if (err_buf) snprintf(err_buf, err_cap, "Invalid PrivateKey");
                    return -1;
                }
                has_priv = 1;
            } else if (strcmp(key, "Address") == 0) {
                char buf[256];
                snprintf(buf, sizeof(buf), "%s", val);
                char *tok = strtok(buf, ",");
                while (tok) {
                    char *c = trim(tok);
                    if (!strchr(c, ':')) { /* IPv4 */
                        wg_cidr_t cidr;
                        if (parse_cidr(c, &cidr) == 0 && !has_addr) {
                            snprintf(cfg->address_v4, sizeof(cfg->address_v4), "%s", cidr.ip);
                            cfg->address_v4_prefix = cidr.prefix_len;
                            has_addr = 1;
                        }
                    }
                    tok = strtok(NULL, ",");
                }
            } else if (strcmp(key, "DNS") == 0) {
                char buf[256];
                snprintf(buf, sizeof(buf), "%s", val);
                char *tok = strtok(buf, ",");
                while (tok && cfg->dns_count < WG_MAX_DNS) {
                    char *c = trim(tok);
                    if (!strchr(c, ':')) { /* IPv4 DNS */
                        snprintf(cfg->dns[cfg->dns_count++], 64, "%s", c);
                    }
                    tok = strtok(NULL, ",");
                }
            } else if (strcmp(key, "MTU") == 0) {
                int m = atoi(val);
                if (m >= 576 && m <= 1500) cfg->mtu = m;
            }
        } else if (section == 2) {
            if (strcmp(key, "PublicKey") == 0) {
                if (wg_base64_decode_key(val, cfg->peer_public_key) != 0) {
                    if (err_buf) snprintf(err_buf, err_cap, "Invalid Peer PublicKey");
                    return -1;
                }
                has_pub = 1;
            } else if (strcmp(key, "PresharedKey") == 0) {
                if (wg_base64_decode_key(val, cfg->preshared_key) != 0) {
                    if (err_buf) snprintf(err_buf, err_cap, "Invalid PresharedKey");
                    return -1;
                }
                cfg->has_preshared_key = 1;
            } else if (strcmp(key, "Endpoint") == 0) {
                char *rbracket = strrchr(val, ']');
                char *colon = strrchr(val, ':');
                if (colon && (!rbracket || colon > rbracket)) {
                    *colon = '\0';
                    const char *host = val;
                    if (host[0] == '[' && rbracket) {
                        *rbracket = '\0';
                        host++;
                    }
                    snprintf(cfg->endpoint_host, sizeof(cfg->endpoint_host), "%s", host);
                    cfg->endpoint_port = (uint16_t)atoi(colon + 1);
                    if (cfg->endpoint_port > 0) has_ep = 1;
                }
            } else if (strcmp(key, "AllowedIPs") == 0) {
                char buf[512];
                snprintf(buf, sizeof(buf), "%s", val);
                char *tok = strtok(buf, ",");
                while (tok && cfg->allowed_ips_count < WG_MAX_ALLOWED_IPS) {
                    char *c = trim(tok);
                    if (!strchr(c, ':')) { /* IPv4 route */
                        if (parse_cidr(c, &cfg->allowed_ips[cfg->allowed_ips_count]) == 0) {
                            cfg->allowed_ips_count++;
                        }
                    }
                    tok = strtok(NULL, ",");
                }
            } else if (strcmp(key, "PersistentKeepalive") == 0) {
                int ka = atoi(val);
                if (ka >= 0) cfg->persistent_keepalive = ka;
            }
        }
    }

    if (!has_priv || !has_pub || !has_addr || !has_ep) {
        if (err_buf) snprintf(err_buf, err_cap, "Missing required field (PrivateKey, Address, PublicKey, or Endpoint)");
        return -1;
    }
    return 0;
}
