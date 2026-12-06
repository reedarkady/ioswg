# WireGuard9 — клиент WireGuard для iPad 3 (iOS 9.3.6, armv7, Jailbreak)

Лёгкий клиент WireGuard на **Objective-C + чистом C99** без зависимостей от Swift, Go и Xcode.

## Что внутри
- `core/` — собственная реализация протокола WireGuard (`Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`, BLAKE2s, X25519, ChaCha20-Poly1305, XChaCha20-Poly1305, TAI64N, анти-реплей, keepalive, парсер `.conf`).
- `PacketTunnel/` — расширение `NEPacketTunnelProvider` для iOS 9.0+.
- `App/` — интерфейс под iPad (вставка `.conf`, проверка, кнопка Connect/Disconnect, лог).
- `.github/workflows/build.yml` — автосборка `.ipa` на GitHub Actions (`ubuntu-latest`) через Theos.

## Как собрать `.ipa` с Windows 10 через GitHub
1. Создайте новый репозиторий на GitHub (можно приватный) и залейте туда все файлы из этого архива (включая скрытую папку `.github/workflows/build.yml`).
2. Откройте вкладку **Actions** в репозитории и запустите workflow **Build WireGuard9 IPA (iOS 9.3.6 armv7)** (или он запустится автоматически при `git push`).
3. После завершения сборки скачайте артефакт **`WireGuard9-iOS9-armv7-ipa`** (внутри `WireGuard9-iOS9-armv7.ipa`).

## Как установить на джейлбрейкнутый iPad 3 (iOS 9.3.6)
Поскольку приложению нужны системные права `com.apple.developer.networking.networkextension`:
1. Убедитесь, что на iPad установлен **AppSync Unified** (из Cydia / Zebra).
2. Установите `WireGuard9-iOS9-armv7.ipa` через **Filza** (прямо на iPad) или с Windows 10 через **3uTools** / **Sideloadly** (в режиме без переподписи / *Ad-hoc / AppSync*, чтобы не стереть `entitlements.plist`!).
   - *Важно:* если переподписать `.ipa` бесплатным Apple ID, он затрёт `com.apple.developer.networking.networkextension` и туннель не запустится. Нужна именно установка с сохранением `ldid`-подписи через AppSync (или Filza / `appinst`).
3. Откройте **WireGuard9**, вставьте свой `.conf` (из буфера обмена кнопкой *Paste from Clipboard*), нажмите **Save & Validate** и **Connect**.
4. При первом запуске iOS попросит разрешение на добавление VPN-конфигурации — нажмите **Allow**.
