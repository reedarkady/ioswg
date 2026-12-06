#import "PacketTunnelProvider.h"
#include "../core/wg_config.h"
#include "../core/wg_protocol.h"
#include "../core/wg_crypto.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static NSString * const kAppGroupID = @"group.com.wg9.wireguard";
static NSString * const kConfKey    = @"wg_conf_text";
static NSString * const kLogKey     = @"wg_tunnel_log";

@interface PacketTunnelProvider () {
    wg_ctx_t _wg;
    wg_config_t _cfg;
    int _udpSock;
    BOOL _running;
    BOOL _tunnelReady;
    dispatch_queue_t _wgQueue;
    dispatch_source_t _readSource;
    dispatch_source_t _timerSource;
    void (^_startCompletion)(NSError * _Nullable);
}
@end

@implementation PacketTunnelProvider

static uint64_t monotonic_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec;
}

static NSString *prefix_to_netmask(int prefix) {
    if (prefix <= 0) return @"0.0.0.0";
    if (prefix >= 32) return @"255.255.255.255";
    uint32_t mask = 0xFFFFFFFFU << (32 - prefix);
    return [NSString stringWithFormat:@"%u.%u.%u.%u",
            (mask >> 24) & 0xff, (mask >> 16) & 0xff,
            (mask >> 8) & 0xff, mask & 0xff];
}

- (void)appendLog:(NSString *)msg {
    NSUserDefaults *shared = [[NSUserDefaults alloc] initWithSuiteName:kAppGroupID];
    NSString *prev = [shared stringForKey:kLogKey] ?: @"";
    NSDateFormatter *df = [[NSDateFormatter alloc] init];
    [df setDateFormat:@"HH:mm:ss"];
    NSString *line = [NSString stringWithFormat:@"[%@] %@\n", [df stringFromDate:[NSDate date]], msg];
    NSString *combined = [prev stringByAppendingString:line];
    if (combined.length > 4000) {
        combined = [combined substringFromIndex:combined.length - 4000];
    }
    [shared setObject:combined forKey:kLogKey];
    [shared synchronize];
}

- (int)openUDPSocketToHost:(const char *)host port:(uint16_t)port {
    struct addrinfo hints, *res = NULL, *rp = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;

    char portStr[16];
    snprintf(portStr, sizeof(portStr), "%u", port);
    int gai = getaddrinfo(host, portStr, &hints, &res);
    if (gai != 0 || !res) {
        [self appendLog:[NSString stringWithFormat:@"DNS error: %s", gai_strerror(gai)]];
        return -1;
    }

    int sock = -1;
    for (rp = res; rp != NULL; rp = rp->ai_next) {
        sock = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (sock < 0) continue;

        int flags = fcntl(sock, F_GETFL, 0);
        if (flags >= 0) fcntl(sock, F_SETFL, flags | O_NONBLOCK);

        if (connect(sock, rp->ai_addr, rp->ai_addrlen) == 0) {
            break;
        }
        close(sock);
        sock = -1;
    }
    freeaddrinfo(res);
    return sock;
}

- (void)sendHandshakeInitiation {
    uint8_t msg[WG_HANDSHAKE_INIT_LEN];
    if (wg_create_initiation(&_wg, msg, monotonic_sec()) == 0) {
        send(_udpSock, msg, sizeof(msg), 0);
        [self appendLog:@"Sent WireGuard handshake initiation"];
    }
}

- (void)applyNetworkSettingsAndStartLoop {
    NEPacketTunnelNetworkSettings *settings =
        [[NEPacketTunnelNetworkSettings alloc] initWithTunnelRemoteAddress:[NSString stringWithUTF8String:_cfg.endpoint_host]];

    NSString *v4Addr = [NSString stringWithUTF8String:_cfg.address_v4];
    NSString *v4Mask = prefix_to_netmask(_cfg.address_v4_prefix);
    NEIPv4Settings *ipv4 = [[NEIPv4Settings alloc] initWithAddresses:@[v4Addr] subnetMasks:@[v4Mask]];

    NSMutableArray<NEIPv4Route *> *routes = [NSMutableArray array];
    if (_cfg.allowed_ips_count == 0) {
        [routes addObject:[NEIPv4Route defaultRoute]];
    } else {
        for (int i = 0; i < _cfg.allowed_ips_count; i++) {
            NSString *dest = [NSString stringWithUTF8String:_cfg.allowed_ips[i].ip];
            NSString *mask = prefix_to_netmask(_cfg.allowed_ips[i].prefix_len);
            if ([dest isEqualToString:@"0.0.0.0"] && _cfg.allowed_ips[i].prefix_len == 0) {
                [routes addObject:[NEIPv4Route defaultRoute]];
            } else {
                [routes addObject:[[NEIPv4Route alloc] initWithDestinationAddress:dest subnetMask:mask]];
            }
        }
    }
    ipv4.includedRoutes = routes;
    settings.IPv4Settings = ipv4;
    settings.MTU = @(_cfg.mtu);

    if (_cfg.dns_count > 0) {
        NSMutableArray<NSString *> *dnsServers = [NSMutableArray array];
        for (int i = 0; i < _cfg.dns_count; i++) {
            [dnsServers addObject:[NSString stringWithUTF8String:_cfg.dns[i]]];
        }
        settings.DNSSettings = [[NEDNSSettings alloc] initWithServers:dnsServers];
    }

    __weak typeof(self) weakSelf = self;
    [self setTunnelNetworkSettings:settings completionHandler:^(NSError * _Nullable error) {
        typeof(self) strongSelf = weakSelf;
        if (!strongSelf) return;
        if (error) {
            [strongSelf appendLog:[NSString stringWithFormat:@"setTunnelNetworkSettings error: %@", error.localizedDescription]];
            if (strongSelf->_startCompletion) {
                strongSelf->_startCompletion(error);
                strongSelf->_startCompletion = nil;
            }
            return;
        }
        strongSelf->_tunnelReady = YES;
        [strongSelf appendLog:@"Tunnel interface UP"];
        if (strongSelf->_startCompletion) {
            strongSelf->_startCompletion(nil);
            strongSelf->_startCompletion = nil;
        }
        [strongSelf readPacketsFromTUN];
    }];
}

- (void)readPacketsFromTUN {
    if (!_running) return;
    __weak typeof(self) weakSelf = self;
    [self.packetFlow readPacketsWithCompletionHandler:^(NSArray<NSData *> *packets, NSArray<NSNumber *> *protocols) {
        typeof(self) strongSelf = weakSelf;
        if (!strongSelf || !strongSelf->_running) return;

        dispatch_async(strongSelf->_wgQueue, ^{
            if (!strongSelf->_running || strongSelf->_udpSock < 0) return;
            uint64_t now = monotonic_sec();
            uint8_t outBuf[2048];
            for (NSUInteger i = 0; i < packets.count; i++) {
                NSData *pkt = packets[i];
                if (pkt.length == 0 || pkt.length > 1800) continue;
                int wlen = wg_encrypt_transport(&strongSelf->_wg,
                                                (const uint8_t *)pkt.bytes, pkt.length,
                                                outBuf, sizeof(outBuf), now);
                if (wlen > 0) {
                    send(strongSelf->_udpSock, outBuf, (size_t)wlen, 0);
                }
            }
        });

        [strongSelf readPacketsFromTUN];
    }];
}

- (void)handleIncomingUDP {
    uint8_t rxBuf[2048];
    uint8_t ipBuf[2048];

    while (_running && _udpSock >= 0) {
        ssize_t n = recv(_udpSock, rxBuf, sizeof(rxBuf), 0);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            break;
        }
        if (n < 4) continue;

        uint32_t msgType = (uint32_t)rxBuf[0] | ((uint32_t)rxBuf[1] << 8) |
                           ((uint32_t)rxBuf[2] << 16) | ((uint32_t)rxBuf[3] << 24);
        uint64_t now = monotonic_sec();

        if (msgType == WG_MSG_RESPONSE && n == WG_HANDSHAKE_RESP_LEN) {
            if (wg_consume_response(&_wg, rxBuf, (size_t)n, now) == 0) {
                [self appendLog:@"Handshake complete! Session active."];
                if (!_tunnelReady) {
                    [self applyNetworkSettingsAndStartLoop];
                }
            }
        } else if (msgType == WG_MSG_COOKIE && n == WG_COOKIE_REPLY_LEN) {
            wg_consume_cookie(&_wg, rxBuf, (size_t)n, now);
        } else if (msgType == WG_MSG_TRANSPORT) {
            int ipLen = wg_decrypt_transport(&_wg, rxBuf, (size_t)n, ipBuf, sizeof(ipBuf), now);
            if (ipLen > 0 && _tunnelReady) {
                uint8_t ver = (ipBuf[0] >> 4) & 0x0f;
                NSNumber *proto = (ver == 6) ? @(AF_INET6) : @(AF_INET);
                NSData *data = [NSData dataWithBytes:ipBuf length:(NSUInteger)ipLen];
                [self.packetFlow writePackets:@[data] withProtocols:@[proto]];
            }
        }
    }
}

- (void)onTimerTick {
    if (!_running || _udpSock < 0) return;
    uint64_t now = monotonic_sec();

    if (!_wg.current.valid) {
        if (now - _wg.last_handshake_sent >= WG_REKEY_TIMEOUT) {
            [self sendHandshakeInitiation];
        }
        return;
    }

    if (now - _wg.current.created_at >= WG_REKEY_AFTER_TIME && !_wg.handshake_in_progress) {
        [self sendHandshakeInitiation];
    }

    if (_cfg.persistent_keepalive > 0 &&
        (now - _wg.last_sent_packet >= (uint64_t)_cfg.persistent_keepalive)) {
        uint8_t ka[64];
        int len = wg_encrypt_transport(&_wg, NULL, 0, ka, sizeof(ka), now);
        if (len > 0) {
            send(_udpSock, ka, (size_t)len, 0);
        }
    }
}

- (void)startTunnelWithOptions:(NSDictionary<NSString *,NSObject *> *)options
             completionHandler:(void (^)(NSError * _Nullable))completionHandler {
    _udpSock = -1;
    _wgQueue = dispatch_queue_create("com.wg9.wireguard.tunnel", DISPATCH_QUEUE_SERIAL);

    NSUserDefaults *shared = [[NSUserDefaults alloc] initWithSuiteName:kAppGroupID];
    [shared setObject:@"" forKey:kLogKey];
    [shared synchronize];

    NSString *confText = nil;
    if ([self.protocolConfiguration isKindOfClass:[NETunnelProviderProtocol class]]) {
        NETunnelProviderProtocol *proto = (NETunnelProviderProtocol *)self.protocolConfiguration;
        confText = proto.providerConfiguration[@"conf"];
    }
    if (!confText || confText.length == 0) {
        confText = [shared stringForKey:kConfKey];
    }

    if (!confText || confText.length == 0) {
        NSError *err = [NSError errorWithDomain:@"com.wg9.wireguard" code:1
                                       userInfo:@{NSLocalizedDescriptionKey: @"No WireGuard config found"}];
        completionHandler(err);
        return;
    }

    char errBuf[128] = {0};
    if (wg_config_parse(confText.UTF8String, &_cfg, errBuf, sizeof(errBuf)) != 0) {
        NSString *msg = [NSString stringWithUTF8String:errBuf];
        [self appendLog:[NSString stringWithFormat:@"Config error: %@", msg]];
        NSError *err = [NSError errorWithDomain:@"com.wg9.wireguard" code:2
                                       userInfo:@{NSLocalizedDescriptionKey: msg}];
        completionHandler(err);
        return;
    }

    wg_ctx_init(&_wg, _cfg.private_key, _cfg.peer_public_key,
                _cfg.has_preshared_key ? _cfg.preshared_key : NULL);

    _udpSock = [self openUDPSocketToHost:_cfg.endpoint_host port:_cfg.endpoint_port];
    if (_udpSock < 0) {
        NSError *err = [NSError errorWithDomain:@"com.wg9.wireguard" code:3
                                       userInfo:@{NSLocalizedDescriptionKey: @"Failed to open UDP socket"}];
        completionHandler(err);
        return;
    }

    _running = YES;
    _tunnelReady = NO;
    _startCompletion = [completionHandler copy];

    __weak typeof(self) weakSelf = self;
    _readSource = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, (uintptr_t)_udpSock, 0, _wgQueue);
    dispatch_source_set_event_handler(_readSource, ^{
        [weakSelf handleIncomingUDP];
    });
    dispatch_resume(_readSource);

    _timerSource = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, _wgQueue);
    dispatch_source_set_timer(_timerSource, dispatch_time(DISPATCH_TIME_NOW, NSEC_PER_SEC), NSEC_PER_SEC, NSEC_PER_SEC / 4);
    dispatch_source_set_event_handler(_timerSource, ^{
        [weakSelf onTimerTick];
    });
    dispatch_resume(_timerSource);

    dispatch_async(_wgQueue, ^{
        [weakSelf sendHandshakeInitiation];
    });
}

- (void)stopTunnelWithReason:(NEProviderStopReason)reason completionHandler:(void (^)(void))completionHandler {
    dispatch_async(_wgQueue, ^{
        self->_running = NO;
        self->_tunnelReady = NO;
        if (self->_readSource) {
            dispatch_source_cancel(self->_readSource);
            self->_readSource = nil;
        }
        if (self->_timerSource) {
            dispatch_source_cancel(self->_timerSource);
            self->_timerSource = nil;
        }
        if (self->_udpSock >= 0) {
            close(self->_udpSock);
            self->_udpSock = -1;
        }
        wg_ctx_free(&self->_wg);
        [self appendLog:@"Tunnel stopped"];
        completionHandler();
    });
}

@end
