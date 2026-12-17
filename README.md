<h1 align="center">warpforge</h1>

<p align="center">
  CLI utility and lightweight <strong>egui</strong> GUI (<code>warpforge-gui</code>) for generating working <strong>Cloudflare WARP (AmneziaWG 1.5 / 2.0 / 3.0 / 3.1)</strong> configs with in-memory endpoint &amp; SmartDNS scanning and smoke testing (without creating an OS interface or modifying system routes).
</p>

<p align="center">
  <a href="https://github.com/kilobyt1/warpforge/releases/latest"><img src="https://img.shields.io/github/v/release/kilobyt1/warpforge" alt="Release"></a>
  <a href="https://github.com/kilobyt1/warpforge/actions/workflows/release.yml"><img src="https://github.com/kilobyt1/warpforge/actions/workflows/release.yml/badge.svg" alt="Build and Release"></a>
  <a href="https://github.com/kilobyt1/warpforge/releases"><img src="https://img.shields.io/github/downloads/kilobyt1/warpforge/total" alt="Downloads"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/kilobyt1/warpforge" alt="License"></a>
  <a href="https://t.me/+_jsj3pvTqwc4Yzg6"><img src="https://img.shields.io/badge/Telegram-Chat-26A5E4?logo=telegram&logoColor=white" alt="Telegram Chat"></a>
</p>

<p align="center">
  Documentation: <strong>🇬🇧 English</strong> · <a href="README.ru.md">🇷🇺 Русский</a>
</p>

## Features
- **Lightweight `egui` GUI (`warpforge-gui`):** all parameters are available on a single screen (`WARP 1.5 / 2.0 / 3.0 / 3.1` presets, `I1`/`I2` profiles or custom domain/text generation, `Jc`/`Jmin`/`Jmax`, `S1..S4`, `H1..H4`, `MTU`, `PersistentKeepalive`, `IPv6`, AWG 3.0/3.1 timings, live editable `.conf` preview, task cancellation, and `RU / EN` switcher). No automatic network scan runs at startup — endpoint and DNS checks start only when clicked.
- **Local key generation & Cloudflare registration:** X25519 keypair is generated locally and the private key never leaves your machine; registration talks directly to Cloudflare's official API (`api.devices.cloudflare.com`) with optional `--proxy` and local account caching (`warp-account.json`) that reuses keys across routine operations without unintended rotation.
- **User-selected WARP endpoints:** parallel probing of WARP pools inside isolated in-memory `amneziawg-go/v3` `netstack` tunnels showing ping, packet loss, edge colo (`NODE`), and `EXIT IP`. Pick any working endpoint or enter your own.
- **Per-service DNS / SmartDNS grid scanning:**
  - Built-in catalog (`Geohide DNS` 7-node grid, `dns.wlrus.cfd`, `dns.bezmezhau.com`, `d.webshiftvpn.ru`, `dns.dagami.ru`, `dns.malw.link`, `dns.geodema.love`, `dns.dns-ai.ru`, `dns.magicdns.ru`, `dns.zapret.moe`, plus `Cloudflare`, `Google DNS`, `Quad9`) stored in editable `dns-providers.json`;
  - Scan a single provider grid or all services inside the tunnel in memory; dead nodes are filtered out automatically and healthy nodes are placed into `DNS = ...`;
  - Classified by behavior: `SmartDNS [IPv4-clean]`, `SmartDNS [IPv6/AAAA]`, `SmartDNS [Partial/Special]`, `Standard (no geo-bypass)`, `Unavailable / DoH-only`.
- **In-memory Smoke Test & current-route check:** verifies `cdn-cgi/trace` (`warp=on|plus`, region, handshake & trace RTT), plus separate DNS and HTTPS checks for YouTube, Telegram, Discord, Instagram, Gemini, Antigravity API, ChatGPT, and Claude inside `netstack` before exporting, alongside an optional non-tunnel `Current Network` trace check. Safe auto-numbering (`awg-warp-1.conf`, `-2`, ...) avoids overwriting existing profiles unless `--overwrite` / `Overwrite` is enabled.

## Download
Prebuilt archives for `macos-arm64` (Apple Silicon), `macos-amd64` (Intel), `windows-amd64`, `windows-arm64`, `linux-amd64`, and `linux-arm64` are available on the [Releases page](https://github.com/kilobyt1/warpforge/releases/latest).

Extract the archive and keep `warpforge`, `warpforge-gui`, and `dns-providers.json` in the same folder.

## Build from Source

CLI + backend (`warpforge`):
```bash
go build -o warpforge .
```

GUI (`warpforge-gui`, placed next to `warpforge`):
```bash
cd gui && cargo build --release && cp target/release/warpforge-gui ../
```

## Usage

Launch GUI:
```bash
./warpforge-gui
```

Launch interactive CLI:
```bash
./warpforge
```

On Windows PowerShell (inside the extracted folder):
```powershell
.\warpforge-gui.exe
# or CLI:
.\warpforge.exe
```

On macOS (quick download without Gatekeeper quarantine):
```bash
mkdir -p warpforge && curl -fsSL https://github.com/kilobyt1/warpforge/releases/latest/download/warpforge-macos-arm64.tar.gz | tar -xz -C warpforge
cd warpforge && ./warpforge-gui
```
*(For Intel Mac replace `arm64` with `amd64`. If downloaded via a browser, clear quarantine with `xattr -cr .` inside the extracted folder.)*

If an active WireGuard/AmneziaWG tunnel with `fwmark` (for example `0xca6c`) is already running on Linux, pass `--bypass-mark` so probes bypass the active VPN directly:
```bash
sudo ./warpforge --bypass-mark 0xca6c
```
*(In the GUI, use the `Bypass via SO_MARK` checkbox in the top bar; if `CAP_NET_ADMIN` / `root` is required for `SO_MARK`, launch the GUI via `sudo -E ./warpforge-gui` or temporarily disable the active VPN.)*

Useful CLI flags:
- `-lang auto|ru|en` — interface language (GUI also has a `RU | EN` toggle)
- `-out awg-warp.conf` — output config path (auto-numbers `-1`, `-2`, ... if it exists unless `-overwrite` is set)
- `-overwrite` — overwrite an existing `.conf` instead of auto-numbering
- `-account warp-account.json` — WARP account cache JSON (empty string disables saving; cached keys are reused by default)
- `-fresh` — register a fresh WARP account instead of reusing cache
- `-rotate` — rotate key on the existing WARP account (invalidates older configs)
- `-check-network` — check current direct Cloudflare route (`loc`, `colo`, `warp`) without registering or exporting
- `-proxy URL` — optional HTTP/SOCKS proxy for Cloudflare registration API
- `-version 1.5|2.0|3.0|3.1` — AmneziaWG config preset
- `-keepalive 25` — `PersistentKeepalive` seconds (`0` disables)
- `-mtu 1280` — interface MTU
- `-dns-service geohide|wlrus|dagami|malw|webshift|bezmezhau|cloudflare|all` — check a specific DNS provider grid
- `-i1 quic|dns|sip|raw|none|custom` — `I1` obfuscation profile
- `-i1-text example.com` — custom domain or text input for `I1` generation
- `-awg30-random` — randomize AWG 3.0 padding and timing ranges
- `-scan` — run endpoint scan in `-yes` non-interactive mode
- `-sample 4` — IPs sampled per WARP `/24` subnet
- `-all-ports` — probe extended WARP UDP ports too
- `-compare-direct` — compare DNS inside tunnel vs direct to tag `Universal-DNS` / `Tunnel-only-DNS` / `RU-only(direct)`
- `-scan-ipv6` — additionally probe IPv6 (`AAAA`) DNS nodes and test IPv6 HTTPS/SmartDNS answers
- `-ipv6` — include IPv6 address and `::/0` route in the generated config
- `-yes` — non-interactive mode

## AmneziaWG Client Compatibility
> Generated configs are **for AmneziaWG clients only** (or AWG-compatible forks) — standard WireGuard clients do not support `S1..S4`, `Jc..Jmax`, `H1..H4`, `I1`, etc.

| Preset in `warpforge` | Included Parameters | Minimum AmneziaWG Client |
| --- | --- | --- |
| `WARP 1.5` | `S1`, `S2`, `Jc..Jmax`, `H1..H4`, `I1` | AmneziaWG `1.0+` |
| `WARP 2.0` | + `S3`, `S4`, dynamic QUIC `I1` | AmneziaWG `2.0+` |
| `WARP 3.0` | + `ContentPaddingAddition`, rekey timings, SIP `I1`/`I2` | AmneziaWG `3.0+` |
| `WARP 3.1` | + `RandomTrailers = on`, `DisableCookies = on` | AmneziaWG `3.1+` |

## Credits
- [amnezia-vpn/amneziawg-go](https://github.com/amnezia-vpn/amneziawg-go) — AmneziaWG userspace engine & `netstack`
- [vernette/warpscout](https://github.com/vernette/warpscout) — in-memory WARP endpoint probing architecture, WARP IP pools, and `I1` packet profiles inspiration
- `warp-generation-config.github.io` — AWG 3.0 / 3.1 presets and randomization parameter ranges

## License
Licensed under the **GNU General Public License v3.0 (GPL-3.0)** — see [LICENSE](LICENSE).
