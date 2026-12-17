<h1 align="center">warpforge</h1>

<p align="center">
  Утилита и лёгкий <strong>egui</strong>-GUI (<code>warpforge-gui</code>) для генерации рабочих конфигов <strong>Cloudflare WARP (AmneziaWG 1.5 / 2.0 / 3.0 / 3.1)</strong> со встроенным сканером эндпоинтов, проверкой сеток DNS/SmartDNS и тестированием готовой связки в памяти (без создания системного интерфейса и изменения маршрутов ОС).
</p>

<p align="center">
  <a href="https://github.com/kilobyt1/warpforge/releases/latest"><img src="https://img.shields.io/github/v/release/kilobyt1/warpforge" alt="Release"></a>
  <a href="https://github.com/kilobyt1/warpforge/actions/workflows/release.yml"><img src="https://github.com/kilobyt1/warpforge/actions/workflows/release.yml/badge.svg" alt="Build and Release"></a>
  <a href="https://github.com/kilobyt1/warpforge/releases"><img src="https://img.shields.io/github/downloads/kilobyt1/warpforge/total" alt="Downloads"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/kilobyt1/warpforge" alt="License"></a>
  <a href="https://t.me/+_jsj3pvTqwc4Yzg6"><img src="https://img.shields.io/badge/Telegram-Chat-26A5E4?logo=telegram&logoColor=white" alt="Telegram Chat"></a>
</p>

<p align="center">
  Документация: <a href="README.md">🇬🇧 English</a> · <strong>🇷🇺 Русский</strong>
</p>

## Возможности
- **Лёгкий GUI на `egui` (`warpforge-gui`):** все настройки доступны сразу на одном экране (пресеты `WARP 1.5 / 2.0 / 3.0 / 3.1`, генерация `I1`/`I2` по профилю или домену/тексту, `Jc`/`Jmin`/`Jmax`, `S1..S4`, `H1..H4`, `MTU`, `PersistentKeepalive`, `IPv6`, параметры AWG 3.0/3.1, редактируемый предпросмотр `.conf`, отмена долгих операций и переключатель `RU / EN`). Никакого автоматического скана при запуске — проверки запускаются только по кнопке.
- **Локальная генерация ключей и прямая регистрация:** пара X25519 генерируется на ПК, приватный ключ никуда не отправляется; регистрация идёт напрямую через официальный API Cloudflare (`api.devices.cloudflare.com`), с опциональным `--proxy` и кэшированием аккаунта (`warp-account.json`) без лишней ротации ключей при обычных действиях.
- **Скан эндпоинтов с выбором пользователя:** параллельный перебор пулов WARP через изолированный `netstack` (`amneziawg-go/v3`) с отображением пинга, потерь, пограничного узла (`NODE`) и `EXIT IP`. Пользователь сам выбирает нужный эндпоинт (или вводит свой).
- **Выбор и проверка DNS по сеткам сервисов:**
  - Встроенный каталог в редактируемом `dns-providers.json` (`Geohide DNS` с сеткой из 7 узлов, `dns.wlrus.cfd`, `dns.bezmezhau.com`, `d.webshiftvpn.ru`, `dns.dagami.ru`, `dns.malw.link`, `dns.geodema.love`, `dns.dns-ai.ru`, `dns.magicdns.ru`, `dns.zapret.moe`, плюс `Cloudflare`, `Google DNS`, `Quad9`);
  - Можно сразу выбрать нужный сервис или просканировать все доступные внутри туннеля в памяти; мёртвые узлы внутри выбранной сетки автоматически отсеиваются, а все живые IP сервиса попадают в `DNS = ...`;
  - Разделение на категории (`SmartDNS [IPv4-clean]`, `SmartDNS [IPv6/AAAA]`, `SmartDNS [Partial/Special]`, `Standard (no geo-bypass)`, `Unavailable / DoH-only`).
- **Финальный Smoke Test в памяти и проверка текущей сети:** проверяет `cdn-cgi/trace` (`warp=on|plus`, регион, время рукопожатия и trace), а также отдельно DNS и HTTPS для YouTube, Telegram, Discord, Instagram, Gemini, Antigravity API, ChatGPT и Claude прямо через выбранные `Endpoint + DNS` внутри `netstack`, плюс позволяет проверить текущую сеть без туннеля. При сохранении существующие `.conf` автоматически нумеруются (`awg-warp-1.conf`, `-2`, ...), чтобы не затирать рабочие профили без галочки `Перезаписывать` / `-overwrite`.

## Скачивание
Готовые архивы под `macos-arm64` (Apple Silicon), `macos-amd64` (Intel), `windows-amd64`, `windows-arm64`, `linux-amd64` и `linux-arm64` лежат на странице [Releases](https://github.com/kilobyt1/warpforge/releases/latest).

Распакуйте архив и держите `warpforge`, `warpforge-gui` и `dns-providers.json` в одной папке.

## Сборка из исходников

CLI + backend (`warpforge`):
```bash
go build -o warpforge .
```

GUI (`warpforge-gui`, рядом с `warpforge`):
```bash
cd gui && cargo build --release && cp target/release/warpforge-gui ../
```

## Использование

Запуск GUI:
```bash
./warpforge-gui
```

Запуск интерактивного CLI:
```bash
./warpforge
```

В Windows PowerShell (из распакованной папки):
```powershell
.\warpforge-gui.exe
# или CLI:
.\warpforge.exe
```

На macOS (быстрая загрузка без карантина Gatekeeper):
```bash
mkdir -p warpforge && curl -fsSL https://github.com/kilobyt1/warpforge/releases/latest/download/warpforge-macos-arm64.tar.gz | tar -xz -C warpforge
cd warpforge && ./warpforge-gui
```
*(Для Intel Mac замените `arm64` на `amd64`. Если скачивали архив через браузер, снимите карантин в распакованной папке: `xattr -cr .`.)*

Если на Linux уже включён активный WireGuard/AmneziaWG туннель с `fwmark` (например, `0xca6c`), чтобы скан шёл напрямую мимо него:
```bash
sudo ./warpforge --bypass-mark 0xca6c
```
*(В GUI для этого предусмотрена галочка `Обход через SO_MARK` в верхней панели; если права `CAP_NET_ADMIN` / `root` нужны для `SO_MARK`, GUI можно запустить с `sudo -E ./warpforge-gui` или временно выключить активный VPN.)*

Полезные флаги CLI:
- `-lang auto|ru|en` — язык интерфейса (также есть переключатель `RU | EN` в верхней панели GUI)
- `-out awg-warp.conf` — путь к итоговому конфигу (если файл существует и не передан `-overwrite`, добавляется суффикс `-1`, `-2`, ...)
- `-overwrite` — перезаписывать существующий `.conf` вместо авто-нумерации
- `-account warp-account.json` — файл кэша аккаунта WARP (пустая строка отключает сохранение; по умолчанию ключ переиспользуется)
- `-fresh` — зарегистрировать новый WARP-аккаунт вместо переиспользования кэша
- `-rotate` — ротировать ключ существующего WARP-аккаунта (старые конфиги перестанут работать)
- `-check-network` — проверить текущую сеть через Cloudflare trace (`loc`, `colo`, `warp`) без регистрации и экспорта
- `-proxy URL` — опциональный HTTP/SOCKS прокси для регистрации через API Cloudflare
- `-version 1.5|2.0|3.0|3.1` — тип конфига AmneziaWG
- `-keepalive 25` — `PersistentKeepalive` (`0` отключает)
- `-mtu 1280` — MTU интерфейса
- `-dns-service geohide|wlrus|dagami|malw|webshift|bezmezhau|cloudflare|all` — выбрать сетку конкретного DNS-сервиса без общего скана
- `-i1 quic|dns|sip|raw|none|custom` — профиль `I1`-маскировки
- `-i1-text example.com` — домен или произвольный текст для генерации `I1`
- `-awg30-random` — рандомизация параметров AWG 3.0
- `-scan` — сразу запустить скан эндпоинтов в `-yes` режиме
- `-sample 4` — количество IP из каждой `/24` подсети WARP
- `-all-ports` — проверять расширенный список UDP-портов WARP
- `-compare-direct` — дополнительно помечать DNS тегами `Universal-DNS` / `Tunnel-only-DNS` / `RU-only(direct)`
- `-scan-ipv6` — дополнительно сканировать IPv6-узлы (`AAAA`) и проверять `AAAA`-ответы сервисов по HTTPS
- `-ipv6` — добавить IPv6-адрес и `::/0` в итоговый конфиг
- `-yes` — автоматический неинтерактивный режим

## Совместимость с клиентами AmneziaWG
> Конфиги предназначены **только для клиентов AmneziaWG** (или совместимых с AWG) — стандартный клиент WireGuard не поддерживает параметры `S1..S4`, `Jc..Jmax`, `H1..H4`, `I1`.

| Режим в `warpforge` | Что включает | Минимальный клиент AmneziaWG |
| --- | --- | --- |
| `WARP 1.5` | `S1`, `S2`, `Jc..Jmax`, `H1..H4`, `I1` | AmneziaWG `1.0+` |
| `WARP 2.0` | + `S3`, `S4`, динамический QUIC `I1` | AmneziaWG `2.0+` |
| `WARP 3.0` | + `ContentPaddingAddition`, тайминги рекея, SIP `I1`/`I2` | AmneziaWG `3.0+` |
| `WARP 3.1` | + `RandomTrailers = on`, `DisableCookies = on` | AmneziaWG `3.1+` |

## Credits / Вдохновение и зависимости
- [amnezia-vpn/amneziawg-go](https://github.com/amnezia-vpn/amneziawg-go) — userspace-движок AmneziaWG и `netstack`
- [vernette/warpscout](https://github.com/vernette/warpscout) — идея in-memory сканирования WARP через `netstack`, пулы WARP-подсетей и схема `I1`-профилей
- `warp-generation-config.github.io` — пресеты и диапазоны рандомизации параметров AWG 3.0 / 3.1

## Лицензия
Проект распространяется под лицензией **GNU General Public License v3.0 (GPL-3.0)** — см. файл [LICENSE](LICENSE). Исходный код: https://github.com/kilobyt1/warpforge
