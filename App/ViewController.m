#import "ViewController.h"
#import <NetworkExtension/NetworkExtension.h>
#include "../core/wg_config.h"

static NSString * const kAppGroupID = @"group.com.wg9.wireguard";
static NSString * const kConfKey    = @"wg_conf_text";
static NSString * const kLogKey     = @"wg_tunnel_log";
static NSString * const kExtBundle  = @"com.wg9.wireguard.PacketTunnel";

@interface ViewController ()
@property (nonatomic, strong) NETunnelProviderManager *manager;
@property (nonatomic, strong) UILabel *statusLabel;
@property (nonatomic, strong) UIButton *toggleButton;
@property (nonatomic, strong) UITextView *confTextView;
@property (nonatomic, strong) UITextView *logTextView;
@property (nonatomic, strong) NSTimer *logTimer;
@end

@implementation ViewController

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"WireGuard9 (iPad 3 / iOS 9.3.6)";
    self.view.backgroundColor = [UIColor colorWithRed:0.95 green:0.96 blue:0.97 alpha:1.0];

    [self setupUI];
    [self loadSavedConfig];
    [self loadTunnelManager];

    [[NSNotificationCenter defaultCenter] addObserver:self
                                             selector:@selector(vpnStatusDidChange:)
                                                 name:NEVPNStatusDidChangeNotification
                                               object:nil];

    self.logTimer = [NSTimer scheduledTimerWithTimeInterval:1.0
                                                     target:self
                                                   selector:@selector(refreshLog)
                                                   userInfo:nil
                                                    repeats:YES];
}

- (void)dealloc {
    [[NSNotificationCenter defaultCenter] removeObserver:self];
    [self.logTimer invalidate];
}

- (void)setupUI {
    CGFloat w = self.view.bounds.size.width;
    CGFloat h = self.view.bounds.size.height;
    CGFloat top = 74.0;
    CGFloat pad = 16.0;

    self.statusLabel = [[UILabel alloc] initWithFrame:CGRectMake(pad, top, w - pad * 2 - 150, 40)];
    self.statusLabel.font = [UIFont boldSystemFontOfSize:17];
    self.statusLabel.text = @"Status: Loading...";
    self.statusLabel.autoresizingMask = UIViewAutoresizingFlexibleWidth;
    [self.view addSubview:self.statusLabel];

    self.toggleButton = [UIButton buttonWithType:UIButtonTypeSystem];
    self.toggleButton.frame = CGRectMake(w - pad - 140, top, 140, 40);
    self.toggleButton.backgroundColor = [UIColor colorWithRed:0.53 green:0.09 blue:0.10 alpha:1.0];
    [self.toggleButton setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    self.toggleButton.layer.cornerRadius = 8;
    self.toggleButton.titleLabel.font = [UIFont boldSystemFontOfSize:16];
    [self.toggleButton setTitle:@"Connect" forState:UIControlStateNormal];
    [self.toggleButton addTarget:self action:@selector(onToggleVPN) forControlEvents:UIControlEventTouchUpInside];
    self.toggleButton.autoresizingMask = UIViewAutoresizingFlexibleLeftMargin;
    [self.view addSubview:self.toggleButton];

    UIButton *pasteBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    pasteBtn.frame = CGRectMake(pad, top + 50, 160, 34);
    [pasteBtn setTitle:@"Paste from Clipboard" forState:UIControlStateNormal];
    [pasteBtn addTarget:self action:@selector(onPasteConfig) forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:pasteBtn];

    UIButton *saveBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    saveBtn.frame = CGRectMake(pad + 170, top + 50, 140, 34);
    [saveBtn setTitle:@"Save & Validate" forState:UIControlStateNormal];
    [saveBtn addTarget:self action:@selector(onSaveConfig) forControlEvents:UIControlEventTouchUpInside];
    [self.view addSubview:saveBtn];

    CGFloat confTop = top + 92;
    CGFloat availH = h - confTop - pad;
    CGFloat confH = availH * 0.58;
    CGFloat logH = availH - confH - 12;

    self.confTextView = [[UITextView alloc] initWithFrame:CGRectMake(pad, confTop, w - pad * 2, confH)];
    self.confTextView.font = [UIFont fontWithName:@"Menlo" size:13] ?: [UIFont systemFontOfSize:13];
    self.confTextView.autocapitalizationType = UITextAutocapitalizationTypeNone;
    self.confTextView.autocorrectionType = UITextAutocorrectionTypeNo;
    self.confTextView.layer.borderColor = [UIColor lightGrayColor].CGColor;
    self.confTextView.layer.borderWidth = 1.0;
    self.confTextView.layer.cornerRadius = 6.0;
    self.confTextView.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    [self.view addSubview:self.confTextView];

    self.logTextView = [[UITextView alloc] initWithFrame:CGRectMake(pad, confTop + confH + 12, w - pad * 2, logH)];
    self.logTextView.font = [UIFont fontWithName:@"Menlo" size:12] ?: [UIFont systemFontOfSize:12];
    self.logTextView.editable = NO;
    self.logTextView.backgroundColor = [UIColor colorWithWhite:0.12 alpha:1.0];
    self.logTextView.textColor = [UIColor colorWithRed:0.7 green:0.95 blue:0.7 alpha:1.0];
    self.logTextView.layer.cornerRadius = 6.0;
    self.logTextView.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleTopMargin;
    [self.view addSubview:self.logTextView];
}

- (void)loadSavedConfig {
    NSUserDefaults *shared = [[NSUserDefaults alloc] initWithSuiteName:kAppGroupID];
    NSString *saved = [shared stringForKey:kConfKey];
    if (saved.length > 0) {
        self.confTextView.text = saved;
    } else {
        self.confTextView.text =
        @"[Interface]\n"
        @"PrivateKey = <YOUR_PRIVATE_KEY>\n"
        @"Address = 10.66.66.2/32\n"
        @"DNS = 1.1.1.1\n\n"
        @"[Peer]\n"
        @"PublicKey = <SERVER_PUBLIC_KEY>\n"
        @"Endpoint = your.server.ip:51820\n"
        @"AllowedIPs = 0.0.0.0/0\n"
        @"PersistentKeepalive = 25\n";
    }
}

- (void)showAlert:(NSString *)title msg:(NSString *)msg {
    UIAlertController *ac = [UIAlertController alertControllerWithTitle:title
                                                                   message:msg
                                                            preferredStyle:UIAlertControllerStyleAlert];
    [ac addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
    [self presentViewController:ac animated:YES completion:nil];
}

- (void)onPasteConfig {
    NSString *clip = [UIPasteboard generalPasteboard].string;
    if (clip.length > 0) {
        self.confTextView.text = clip;
    }
}

- (BOOL)validateAndSaveConfig:(BOOL)showSuccessAlert {
    [self.view endEditing:YES];
    NSString *text = self.confTextView.text ?: @"";
    wg_config_t cfg;
    char errBuf[128] = {0};
    if (wg_config_parse(text.UTF8String, &cfg, errBuf, sizeof(errBuf)) != 0) {
        [self showAlert:@"Invalid Config" msg:[NSString stringWithUTF8String:errBuf]];
        return NO;
    }

    NSUserDefaults *shared = [[NSUserDefaults alloc] initWithSuiteName:kAppGroupID];
    [shared setObject:text forKey:kConfKey];
    [shared synchronize];

    if (showSuccessAlert) {
        NSString *info = [NSString stringWithFormat:@"Address: %s/%d\nEndpoint: %s:%u",
                          cfg.address_v4, cfg.address_v4_prefix, cfg.endpoint_host, cfg.endpoint_port];
        [self showAlert:@"Config Saved" msg:info];
    }
    return YES;
}

- (void)onSaveConfig {
    [self validateAndSaveConfig:YES];
}

- (void)loadTunnelManager {
    [NETunnelProviderManager loadAllFromPreferencesWithCompletionHandler:^(NSArray<NETunnelProviderManager *> * _Nullable managers, NSError * _Nullable error) {
        dispatch_async(dispatch_get_main_queue(), ^{
            if (error) {
                self.statusLabel.text = [NSString stringWithFormat:@"Error: %@", error.localizedDescription];
                return;
            }
            if (managers.count > 0) {
                self.manager = managers.firstObject;
            } else {
                self.manager = [[NETunnelProviderManager alloc] init];
            }
            [self updateStatusUI];
        });
    }];
}

- (void)vpnStatusDidChange:(NSNotification *)note {
    dispatch_async(dispatch_get_main_queue(), ^{
        [self updateStatusUI];
    });
}

- (void)updateStatusUI {
    if (!self.manager) {
        self.statusLabel.text = @"Status: Not configured";
        return;
    }
    NEVPNStatus st = self.manager.connection.status;
    switch (st) {
        case NEVPNStatusInvalid:
        case NEVPNStatusDisconnected:
            self.statusLabel.text = @"Status: Disconnected";
            [self.toggleButton setTitle:@"Connect" forState:UIControlStateNormal];
            break;
        case NEVPNStatusConnecting:
            self.statusLabel.text = @"Status: Connecting...";
            [self.toggleButton setTitle:@"Disconnect" forState:UIControlStateNormal];
            break;
        case NEVPNStatusConnected:
            self.statusLabel.text = @"Status: Connected";
            [self.toggleButton setTitle:@"Disconnect" forState:UIControlStateNormal];
            break;
        case NEVPNStatusReasserting:
            self.statusLabel.text = @"Status: Reconnecting...";
            [self.toggleButton setTitle:@"Disconnect" forState:UIControlStateNormal];
            break;
        case NEVPNStatusDisconnecting:
            self.statusLabel.text = @"Status: Disconnecting...";
            [self.toggleButton setTitle:@"Connect" forState:UIControlStateNormal];
            break;
    }
}

- (void)onToggleVPN {
    if (!self.manager) return;

    NEVPNStatus st = self.manager.connection.status;
    if (st == NEVPNStatusConnected || st == NEVPNStatusConnecting || st == NEVPNStatusReasserting) {
        [self.manager.connection stopVPNTunnel];
        return;
    }

    if (![self validateAndSaveConfig:NO]) return;

    NETunnelProviderProtocol *proto = [[NETunnelProviderProtocol alloc] init];
    proto.providerBundleIdentifier = kExtBundle;
    proto.serverAddress = @"WireGuard9";
    proto.providerConfiguration = @{@"conf": self.confTextView.text ?: @""};

    self.manager.protocolConfiguration = proto;
    self.manager.localizedDescription = @"WireGuard9";
    self.manager.enabled = YES;

    [self.manager saveToPreferencesWithCompletionHandler:^(NSError * _Nullable error) {
        if (error) {
            dispatch_async(dispatch_get_main_queue(), ^{
                [self showAlert:@"Save VPN Error" msg:error.localizedDescription];
            });
            return;
        }
        [self.manager loadFromPreferencesWithCompletionHandler:^(NSError * _Nullable loadErr) {
            if (loadErr) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    [self showAlert:@"Load VPN Error" msg:loadErr.localizedDescription];
                });
                return;
            }
            NSError *startErr = nil;
            [self.manager.connection startVPNTunnelAndReturnError:&startErr];
            if (startErr) {
                dispatch_async(dispatch_get_main_queue(), ^{
                    [self showAlert:@"Start VPN Error" msg:startErr.localizedDescription];
                });
            }
        }];
    }];
}

- (void)refreshLog {
    NSUserDefaults *shared = [[NSUserDefaults alloc] initWithSuiteName:kAppGroupID];
    NSString *log = [shared stringForKey:kLogKey];
    if (log && ![log isEqualToString:self.logTextView.text]) {
        self.logTextView.text = log;
        if (log.length > 0) {
            [self.logTextView scrollRangeToVisible:NSMakeRange(log.length - 1, 1)];
        }
    }
}

@end
