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

- **Connection checks.** Compare the current network with an isolated WARP tunnel, or test a single endpoint without scanning. Only WarpForge's test traffic passes through the temporary tunnel. Other applications keep their existing routes.
- **Endpoint selection.** Enter an IPv4 address and port, or compare WARP endpoints by latency, packet loss and Cloudflare location.
- **DNS and SmartDNS.** Test [catalog entries](dns-providers.json) individually, by group or all at once. Inspect replies by resolver address and choose the servers for the profile.
- **AmneziaWG profiles.** Choose an AWG preset, adjust `I1`/`I2`, packet headers, timings, MTU, keepalive and routes, then preview and edit the file. The GUI supports English and Russian.

## Download

The [latest release](https://github.com/kilobyt1/warpforge/releases/latest) includes archives for `windows-amd64`, `windows-arm64`, `linux-amd64` and `linux-arm64`. To try changes that have not yet shipped, [build from source](#build-from-source).

Extract the whole archive into a private, writable folder. Keep `warpforge`, `warpforge-gui` and `dns-providers.json` from the same build together. On Windows, both programs have the `.exe` extension.

## Usage

Open `warpforge-gui.exe` on Windows or run `./warpforge-gui` on Linux. Opening the GUI starts no network scan or registration.

1. Choose **Current network only** for a Cloudflare Trace check without a WARP account.
2. Select an AWG version your client supports. The default is **2.0**. Click **Check WARP** to test your endpoint. With the endpoint blank, WarpForge resolves `engage.cloudflareclient.com` through the system resolver and tries one eligible IPv4 address.
3. Review the current network and tunnel separately on **Checks**. For a known endpoint, **Tunnel only** skips the current-network comparison. Click **Run again** to see a summary of the last two to five attempts. It tracks WARP confirmations, successful checks, median connection time and fallback DNS use. This history stays in memory and resets when the profile changes.
4. Optionally select a different endpoint or DNS provider and repeat the check.
5. On **Export**, choose **Preview**. The private key is hidden by default. To change the text, select **Reveal key and edit**. **Save .conf** preserves your edits without regenerating the profile. Review manual edits and your client's `AllowedIPs` rules separately. The connection check uses the form settings.
6. Import the file into a compatible AmneziaWG client to use the profile outside WarpForge.

### Keys and files

WarpForge generates the key pair locally. The first action that needs keys, including preview, reuses the saved account or registers a device with Cloudflare if the cache is missing. Cancelling a check does not undo a completed registration.

- Keep `warp-account.json` and the exported `.conf` private. Both contain the private key. The account file can also contain a token. Copying the full configuration puts the key on your clipboard.
- Relative paths in the GUI start at the backend executable's folder. CLI paths start at the working directory. Use separate files for the account, DNS catalog and profile. Replacing a profile requires confirmation or `--overwrite`.
- For a support request, use **Copy report without IPs**. It includes country and Cloudflare location codes, timings and service results. It omits IP addresses, file paths, keys and raw errors. Review the text before sharing. Full console output may include addresses.

### DNS checks

The **DNS** tab defaults to **Standard DNS only** (Cloudflare, Google DNS and Quad9 in the supplied catalog). Select a WARP endpoint for in-tunnel tests. To test without an endpoint, explicitly select **Check DNS on current connection**. An active VPN may affect the results.

- **Compare with current connection** adds a separate query per address outside the temporary tunnel. These replies never count toward tunnel results.
- For standard resolvers, compare reply counts and median latency per address. WarpForge excludes addresses answering fewer than half of the queries. SmartDNS labels describe individual probes. Use providers you trust with the queried domain names.
- During service checks, a DNS timeout can trigger a retry with the next resolver in your profile. The check tries up to three servers, or retries a single server once. A truncated UDP reply triggers a TCP query to the same server.

### Reading the results

The tunnel row shows **WARP active** or **WARP+ active** when Cloudflare reports `on` or `plus`. Both rows can show the same country. Other services may assign a different region.

WarpForge makes anonymous requests to YouTube, Telegram Web, Gemini and the Antigravity API. The report separates DNS and HTTPS timings. The HTTP count includes redirects and errors. The 2xx count shows successful responses. The expected **401** from Antigravity confirms that the API responded to an unauthenticated request. These checks never run a generation or verify model access.

For offline troubleshooting, open **Checks → Antigravity log · offline diagnostics**, enter the path to a local `language_server.log` and choose **Analyze Antigravity log**. WarpForge examines up to the last 8 MiB, starting from the latest server start marker if present. It summarizes sign-in status and counts lines indicating region, quota and connection errors. Raw log lines stay out of the report.

### Command line

Run `./warpforge` for the interactive CLI and `./warpforge --help` for all options. On Windows PowerShell use `.\warpforge.exe` in place of `./warpforge`. Each command below runs independently.

```bash
./warpforge --dry-run --version 2.0      # Validate locally, without network access or file writes
./warpforge --check-network              # Query Cloudflare without registering a device
./warpforge --check-warp --version 2.0   # Test one endpoint, reusing or creating an account
./warpforge --antigravity-log language_server.log  # Analyze the specified local file
```

`--dry-run` also checks the output path. If a profile already exists, use a new name with `--out`. `--check-warp` skips export. It returns success only if Cloudflare confirms WARP and the service checks return 2xx or the expected Antigravity 401.

| Option | Effect |
| --- | --- |
| `--yes` | Export without prompts. Supply `--endpoint IPv4:port` or request a scan with `--scan`. |
| `--version`, `--i1`, `--i1-text` | Select the AWG version, packet profile and optional domain or text. |
| `--dns`, `--dns-service` | Supply comma-separated IP addresses to skip discovery, or select a service key from the catalog. Use only one option. |
| `--dns-probes`, `--compare-direct` | Set the sample count (1–10) and optionally compare DNS outside the test tunnel. |
| `--account`, `--out` | Set the account cache and output paths. An empty account path disables disk caching. |
| `--fresh`, `--rotate` | Register a new device and replace the cache, or explicitly rotate the existing key. Rotation can invalidate older profiles. |
| `--proxy` | Use an HTTP or SOCKS proxy for Cloudflare registration. |
| `--ipv6`, `--mtu`, `--allowed-ips` | IPv6 requires an account IPv6 address and MTU ≥ 1280. With IPv6 enabled, default routes include `::/0`. Custom routes take precedence. |
| `--strict` | Require the same WARP and service results as `--check-warp` before CLI export. Normally a failed tunnel check stops export and individual service failures produce warnings. |
| `--no-smoke` | Skip the final check. Registration and DNS discovery may still run. Incompatible with `--strict`. |
| `--bypass-mark` | Linux only. Apply an explicit `SO_MARK` to supported sockets. Routing depends on the system's policy rules and requires permission to set the mark. |

## Build from Source

Use Go 1.26, stable Rust with Cargo and a system linker. From the repository root on Linux, build both programs and run the offline tests.

```bash
go build -trimpath -o warpforge .
cargo build --manifest-path gui/Cargo.toml --release --locked
cp gui/target/release/warpforge-gui .
go test ./...
WARPFORGE_TEST_DIR="$PWD" cargo test --manifest-path gui/Cargo.toml --locked
```

On Windows PowerShell, use `go build -trimpath -o warpforge.exe .`, the same Cargo build command and `Copy-Item gui/target/release/warpforge-gui.exe .`. Set `$env:WARPFORGE_TEST_DIR = $PWD.Path` before running `cargo test --manifest-path gui/Cargo.toml --locked` to include integration tests against the compiled backend.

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
