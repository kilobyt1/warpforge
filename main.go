package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"warpforge/internal/config"
	"warpforge/internal/dns"
	"warpforge/internal/i18n"
	"warpforge/internal/warp"
)

var activeLang = i18n.Detect("")

func tr(ru, en string) string {
	return i18n.T(activeLang, ru, en)
}

func main() { os.Exit(run()) }

func run() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if len(os.Args) > 1 && os.Args[1] == "api" {
		return runAPI(ctx, os.Args[2:])
	}
	err := runCLI(ctx, os.Args[1:], os.Stdin)
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, tr("Ошибка:", "Error:"), err)
		if errors.Is(err, context.Canceled) {
			return 130
		}
		if len(os.Args) == 1 {
			pauseIfStandaloneConsole()
		}
		return 1
	}
	return 0
}

func runCLI(ctx context.Context, args []string, stdin io.Reader) error {
	flags := flag.NewFlagSet("warpforge", flag.ContinueOnError)
	var (
		langFlag       = flags.String("lang", "auto", "language / язык интерфейса: auto, ru, en")
		outPath        = flags.String("out", "awg-warp.conf", "output .conf path / путь для сохранения .conf")
		accountPath    = flags.String("account", "warp-account.json", "WARP account cache JSON (empty to disable)")
		freshReg       = flags.Bool("fresh", false, "register a fresh WARP account instead of reusing the cache")
		proxyURL       = flags.String("proxy", "", "optional HTTP/SOCKS proxy for Cloudflare API registration")
		bypassMarkStr  = flags.String("bypass-mark", "", "Linux SO_MARK (e.g. 0xca6c) to bypass active VPN")
		awgVersion     = flags.String("version", "2.0", "AmneziaWG config preset: 1.5, 2.0, 3.0, 3.1")
		i1Profile      = flags.String("i1", "", "I1 obfuscation profile: quic, dns, sip, raw, none, custom")
		i1Input        = flags.String("i1-text", "", "domain or text for I1 generation (e.g. vk.com)")
		awg30Random    = flags.Bool("awg30-random", false, "randomize AWG 3.0 padding/timing ranges")
		customI1       = flags.String("custom-i1", "", "custom I1 value (overrides -i1)")
		customI2       = flags.String("custom-i2", "", "custom I2 value")
		dnsFile        = flags.String("dns-file", dns.DefaultProvidersFile, "DNS providers JSON list path")
		mtuVal         = flags.Int("mtu", warp.TunnelMTU, "interface MTU")
		keepaliveVal   = flags.Int("keepalive", warp.KeepaliveSec, "PersistentKeepalive seconds (0 to omit)")
		allowedIPs     = flags.String("allowed-ips", "", "AllowedIPs (default 0.0.0.0/0 or dual-stack with -ipv6)")
		cpaVal         = flags.String("cpa", "", "AWG 3.0 ContentPaddingAddition (e.g. 27-97)")
		rekeyAfter     = flags.String("rekey-after", "", "AWG 3.0 RekeyAfterTime")
		rekeyTimeout   = flags.String("rekey-timeout", "", "AWG 3.0 RekeyTimeout")
		rejectAfter    = flags.String("reject-after", "", "AWG 3.0 RejectAfterTime")
		keepTimeout    = flags.String("keepalive-timeout", "", "AWG 3.0 KeepaliveTimeout")
		maxHandshakes  = flags.String("max-handshakes", "", "AWG 3.0 MaxHandshakeAttempts")
		randomTrailers = flags.Bool("random-trailers", false, "AWG 3.1 RandomTrailers = on")
		disableCookies = flags.Bool("disable-cookies", false, "AWG 3.1 DisableCookies = on")
		useIPv6        = flags.Bool("ipv6", false, "include IPv6 address and ::/0 route")
		samplePerPool  = flags.Int("sample", 4, "IPs to sample per WARP /24 subnet")
		workers        = flags.Int("workers", 16, "parallel endpoint scanner workers")
		allPorts       = flags.Bool("all-ports", false, "probe extended WARP UDP ports too")
		endpointArg    = flags.String("endpoint", "", "explicit Endpoint (IP:port), skips endpoint scan")
		scanNow        = flags.Bool("scan", false, "run endpoint scan in -yes non-interactive mode")
		dnsArg         = flags.String("dns", "", "explicit comma-separated DNS IPs, skips DNS scan")
		dnsServiceArg  = flags.String("dns-service", "", "DNS service grid (geohide, wlrus, dagami, malw, webshift, bezmezhau, cloudflare, all)")
		dnsProbes      = flags.Int("dns-probes", 4, "DNS queries per standard resolver or HTTPS rounds per SmartDNS server")
		compareDirect  = flags.Bool("compare-direct", false, "also compare DNS directly outside the tunnel")
		extraTargets   = flags.String("targets", "", "extra endpoint IPs or IP:port pairs (comma-separated)")
		noSmoke        = flags.Bool("no-smoke", false, "skip final in-memory smoke test")
		nonInteractive = flags.Bool("yes", false, "non-interactive mode")
	)

	logFile := flags.String("antigravity-log", "", "inspect the selected language_server.log offline (no account access or network)")
	checkNetwork := flags.Bool("check-network", false, "show the current Cloudflare route without WARP registration")
	checkWarp := flags.Bool("check-warp", false, "compare the current route and one in-memory WARP connection without scanning or exporting")
	overwrite := flags.Bool("overwrite", false, "allow replacing an existing configuration")
	rotate := flags.Bool("rotate", false, "explicitly rotate keys of the cached account (invalidates previous configs)")
	dryRun := flags.Bool("dry-run", false, "validate options locally without registration, network checks or writing files")
	strict := flags.Bool("strict", false, "do not export when a service probe fails (HTTP 401 for anonymous Antigravity is expected)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected positional argument, see --help")
	}
	activeLang = i18n.Detect(*langFlag)
	if lang := strings.ToLower(strings.TrimSpace(*langFlag)); lang != "ru" && lang != "en" && lang != "auto" {
		return errors.New("--lang: ru | en | auto")
	}
	if flagSet(flags, "antigravity-log") {
		if flags.NFlag() > 1 && (!flagSet(flags, "lang") || flags.NFlag() > 2) {
			return errors.New("--antigravity-log can only be combined with --lang")
		}
		result, err := inspectLog(*logFile)
		if err != nil {
			return err
		}
		result.print(os.Stdout)
		return nil
	}
	if *checkNetwork {
		if err := checkModeFlags(flags, "check-network", "lang"); err != nil {
			return err
		}
		r, err := currentRoute(ctx, false)
		if err != nil {
			return err
		}
		return printRoute(os.Stdout, r)
	}
	if *checkWarp {
		if err := checkModeFlags(flags, "check-warp", "lang", "account", "endpoint", "dns", "version", "ipv6", "mtu", "proxy", "yes"); err != nil {
			return err
		}
		if !flagSet(flags, "dns") {
			*dnsArg = "1.1.1.1,1.0.0.1"
		}
		*nonInteractive = true
	}
	if flagSet(flags, "dns") && strings.TrimSpace(*dnsArg) == "" || flagSet(flags, "dns-service") && strings.TrimSpace(*dnsServiceArg) == "" {
		return errors.New("empty DNS selection")
	}
	if *dnsArg != "" && *dnsServiceArg != "" {
		return errors.New("--dns and --dns-service cannot be combined")
	}
	if *strict && *noSmoke {
		return errors.New("--strict and --no-smoke cannot be combined")
	}
	if *scanNow && *endpointArg != "" {
		return errors.New("--scan and --endpoint cannot be combined")
	}
	if *nonInteractive && !*scanNow && *endpointArg == "" && !*checkWarp {
		return errors.New(tr("укажите --endpoint или явно разрешите поиск через --scan", "use --endpoint or explicitly request a scan with --scan"))
	}
	if *dnsProbes < 1 || *dnsProbes > 10 {
		return errors.New("--dns-probes: 1..10")
	}
	if *workers < 1 || *samplePerPool < 1 {
		return errors.New("--workers and --sample must be positive")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	bypassMark, err := parseMarkChecked(*bypassMarkStr)
	if err != nil {
		return fmt.Errorf("--bypass-mark: %w", err)
	}
	opts := config.RenderOptions{Endpoint: strings.TrimSpace(*endpointArg), IPv6: *useIPv6, MTU: *mtuVal, Keepalive: *keepaliveVal, AllowedIPs: *allowedIPs}
	if *endpointArg != "" && opts.Endpoint == "" {
		return errors.New("empty --endpoint")
	}
	if *dnsArg != "" {
		opts.DNS, err = config.NormalizeDNS(strings.Split(*dnsArg, ","))
		if err != nil {
			return err
		}
	}
	if err = config.ValidatePreset(opts); err != nil {
		return err
	}
	scanOpts := warp.ScanOptions{SamplePerPool: *samplePerPool, Workers: *workers, Timeout: 3 * time.Second, PingCount: 5, AllPorts: *allPorts, BypassMark: bypassMark, MTU: *mtuVal}
	if *extraTargets != "" {
		scanOpts.ExtraTargets = strings.Split(*extraTargets, ",")
	}
	if err = warp.ValidateScanOptions(scanOpts); err != nil {
		return err
	}
	if !*checkWarp {
		if err = checkOutputs(*outPath, *accountPath, *dnsFile, *overwrite); err != nil {
			return err
		}
	}
	reg := registerOptions{AccountPath: *accountPath, Fresh: *freshReg, Rotate: *rotate, Proxy: *proxyURL}
	if err = reg.check(); err != nil {
		return err
	}
	var catalog []dns.ProviderSpec
	if opts.DNS == nil || flagSet(flags, "dns-file") {
		catalog, err = dns.LoadProvidersChecked(*dnsFile)
		if err != nil {
			return err
		}
		if *dnsServiceArg != "" {
			catalog, err = selectProviders(catalog, strings.Split(*dnsServiceArg, ","))
			if err != nil {
				return err
			}
		}
	}
	reader := newPrompter(ctx, stdin)
	if !*nonInteractive && !*dryRun && !flagSet(flags, "version") {
		*awgVersion, err = promptAWGVersion(reader, *awgVersion)
		if err != nil {
			return err
		}
	}
	if *awgVersion != warp.VersionAWG30 && *awgVersion != warp.VersionAWG31 && (*cpaVal != "" || *rekeyAfter != "" || *rekeyTimeout != "" || *rejectAfter != "" || *keepTimeout != "" || *maxHandshakes != "" || *awg30Random) {
		return errors.New(tr("расширенные параметры требуют AWG 3.0 или 3.1", "extended options require AWG 3.0 or 3.1"))
	}
	if *awgVersion != warp.VersionAWG31 && (*randomTrailers || *disableCookies) {
		return errors.New("--random-trailers and --disable-cookies require AWG 3.1")
	}
	obf, err := warp.PresetObfuscationWithInput(*awgVersion, *i1Profile, *i1Input, *awg30Random)
	if err != nil {
		return err
	}
	if *customI1 != "" {
		obf.I1 = *customI1
		obf.Profile = "custom"
	}
	if *customI2 != "" {
		obf.I2 = *customI2
	}
	if *cpaVal != "" {
		obf.ContentPadding = *cpaVal
	}
	if *rekeyAfter != "" {
		obf.RekeyAfterTime = *rekeyAfter
	}
	if *rekeyTimeout != "" {
		obf.RekeyTimeout = *rekeyTimeout
	}
	if *rejectAfter != "" {
		obf.RejectAfterTime = *rejectAfter
	}
	if *keepTimeout != "" {
		obf.KeepaliveTimeout = *keepTimeout
	}
	if *maxHandshakes != "" {
		obf.MaxHandshakeAttempts = *maxHandshakes
	}
	if flagSet(flags, "random-trailers") {
		obf.RandomTrailers = *randomTrailers
	}
	if flagSet(flags, "disable-cookies") {
		obf.DisableCookies = *disableCookies
	}

	if err := warp.ValidateObfuscation(obf); err != nil {
		return err
	}
	if *checkWarp {
		return checkConnection(ctx, reg, opts, obf, os.Stdout)
	}
	if *dryRun {
		if *useIPv6 && !*freshReg && *accountPath != "" {
			if cached, e := warp.LoadAccount(*accountPath); e == nil && cached.IPv6 == "" {
				return errors.New("the WARP account has no IPv6 address")
			}
		}
		fmt.Printf(tr("Параметры AWG %s проверены. Сеть и файлы не изменялись.\n", "AWG %s options validated. No network operations or files written.\n"), obf.Version)
		return nil
	}
	fmt.Println(tr("=== WarpForge · конфигурация AmneziaWG для WARP ===", "=== WarpForge · AmneziaWG configuration for WARP ==="))
	if bypassMark == 0 {
		if active := detectActiveVPNInterfaces(); len(active) > 0 {
			fmt.Printf(tr("Активный VPN (%s) может влиять на результаты проверок.\n", "An active VPN (%s) may affect test results.\n"), strings.Join(active, ", "))
		}
	}
	if opts.Endpoint == "" && !*scanNow && !*nonInteractive {
		opts.Endpoint, err = promptEndpointAction(reader)
		if err != nil {
			return err
		}
	}
	fmt.Println(tr("[1/5] Подготовка аккаунта WARP…", "[1/5] Preparing WARP account…"))
	acct, err := reg.account(ctx, bypassMark)
	if err != nil {
		return err
	}
	acct, err = tunnelAccount(acct, useIPv6, opts.MTU)
	if err != nil {
		return err
	}
	fmt.Printf("  AWG %s · %s · MTU %d\n", obf.Version, obf.Profile, *mtuVal)
	var endpoints []warp.EndpointResult
	if opts.Endpoint == "" {
		fmt.Println(tr("[2/5] Проверка узлов WARP…", "[2/5] Checking WARP endpoints…"))
		endpoints, err = warp.ScanEndpoints(ctx, acct, obf, scanOpts, nil)
		if err != nil {
			return err
		}
		if len(endpoints) == 0 {
			return errors.New(tr("нет доступных узлов", "no endpoints available"))
		}
		printEndpointTable(endpoints)
		if *nonInteractive {
			opts.Endpoint = endpoints[0].Endpoint
		} else {
			opts.Endpoint, err = promptEndpointChoice(reader, endpoints)
			if err != nil {
				return err
			}
		}
	} else {
		fmt.Printf("[2/5] Endpoint: %s\n", opts.Endpoint)
	}

	if opts.DNS == nil {
		opts.Endpoint, opts.DNS, err = resolveDNSSelection(ctx, reader, acct, obf, opts.Endpoint, endpoints, bypassMark, catalog, *dnsProbes, *mtuVal, *compareDirect, *nonInteractive, *dnsServiceArg != "")
		if err != nil {
			return err
		}
	} else {
		fmt.Printf("[3/5] DNS: %s\n", strings.Join(opts.DNS, ", "))
	}
	cfgText, err := config.RenderValidated(acct, obf, opts)
	if err != nil {
		return err
	}
	if !*noSmoke {
		fmt.Println(tr("[4/5] Проверка выбранного подключения…", "[4/5] Checking selected connection…"))
		meta, checks, err := config.RunSmokeTest(ctx, acct, obf, opts.Endpoint, opts.DNS, opts.MTU, bypassMark)
		if err != nil {
			return fmt.Errorf("%s: %w", tr("туннель не проверен, конфиг не сохранён", "tunnel check failed, configuration not saved"), err)
		}
		fmt.Printf("  Cloudflare: IP=%s colo=%s loc=%s warp=%s\n", meta.ExitIP, meta.Colo, meta.Loc, meta.Warp)
		if !meta.Active() {
			if *strict {
				return errors.New(tr("Cloudflare не подтвердил WARP, профиль не сохранён", "Cloudflare did not confirm WARP, profile not saved"))
			}
			fmt.Println(tr("Внимание! Cloudflare не подтвердил работу WARP.", "Warning! Cloudflare did not confirm active WARP."))
		}
		for _, c := range checks {
			if c.Err != "" {
				fmt.Printf("  %-16s · %s · %s\n", c.Target, c.Status, c.Err)
			} else {
				fmt.Printf("  %-16s · %s · HTTP %d · %s · %d ms\n", c.Target, c.Resolved, c.Code, c.Status, c.RTTMs)
			}
		}
		fmt.Println(tr("Проверка без авторизации не подтверждает доступ к генерации. Регион указан по данным Cloudflare.", "Anonymous probes do not verify generation access. Region is reported by Cloudflare."))
		if !checksPassed(checks) {
			if *strict {
				return errors.New(tr("не все проверки прошли, сохранение отменено", "some checks failed, export cancelled"))
			}
			fmt.Println(tr("Внимание! Есть ошибки проверок. Конфигурация сохраняется с предупреждением.", "Warning: some service checks failed. Saving with warnings."))
		}
	} else {
		fmt.Println(tr("[4/5] Проверка пропущена (--no-smoke)", "[4/5] Checks skipped (--no-smoke)"))
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := saveConfig(*outPath, cfgText, *overwrite); err != nil {
		return err
	}
	fmt.Printf(tr("[5/5] Конфиг сохранён в %s\n", "[5/5] Configuration saved to %s\n"), *outPath)
	if !*nonInteractive {
		pauseIfStandaloneConsole()
	}
	return nil
}

func checksPassed(checks []config.SmokeResult) bool {
	for _, c := range checks {
		if c.Err != "" || !(c.Code >= 200 && c.Code < 300 || c.Code == 401 && c.Target == "Antigravity API") {
			return false
		}
	}
	return len(checks) > 0
}

func flagSet(flags *flag.FlagSet, name string) bool {
	found := false
	flags.Visit(func(f *flag.Flag) {
		if f.Name == name {
			found = true
		}
	})
	return found
}

func detectActiveVPNInterfaces() []string {
	active := make([]string, 0)
	ifaces, err := net.Interfaces()
	if err != nil {
		return active
	}
	for _, ifi := range ifaces {
		if ifi.Flags&net.FlagUp == 0 {
			continue
		}
		if looksLikeVPN(ifi.Name) {
			active = append(active, ifi.Name)
		}
	}
	return active
}

func parseMark(s string) (uint32, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	v, err := strconv.ParseUint(s, 0, 32)
	if err != nil {
		return 0, err
	}
	return uint32(v), nil
}

func parseMarkChecked(s string) (uint32, error) {
	mark, err := parseMark(s)
	if err != nil {
		return 0, err
	}
	if mark != 0 && runtime.GOOS != "linux" {
		return 0, errors.New("SO_MARK requires Linux")
	}
	if mark != 0 && !warp.CanSetMark() {
		return 0, fmt.Errorf("%s", tr(
			"нет прав на SO_MARK (CAP_NET_ADMIN): снимите «Обход через SO_MARK» или запустите через sudo -E",
			"missing SO_MARK permission (CAP_NET_ADMIN): disable SO_MARK bypass or run with sudo -E",
		))
	}
	return mark, nil
}

func looksLikeVPN(name string) bool {
	name = strings.ToLower(name)
	if strings.HasSuffix(name, "-xray") {
		return true
	}
	for _, prefix := range []string{"awg", "wg", "tun", "utun", "xray", "amnezia", "wireguard", "cloudflare warp", "tailscale"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}
