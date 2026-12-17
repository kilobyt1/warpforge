package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"warpforge/internal/config"
	"warpforge/internal/dns"
	"warpforge/internal/fileutil"
	"warpforge/internal/i18n"
	"warpforge/internal/warp"
)

var activeLang = i18n.Detect("")

func tr(ru, en string) string {
	return i18n.T(activeLang, ru, en)
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "api" {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		os.Exit(runAPI(ctx, os.Args[2:]))
	}

	// Keep relative files beside the binary when a GUI/Finder launcher starts with CWD at "/".
	if wd, err := os.Getwd(); err == nil && wd == string(filepath.Separator) {
		if exe, err := os.Executable(); err == nil {
			_ = os.Chdir(filepath.Dir(exe))
		}
	}

	var (
		langFlag       = flag.String("lang", "auto", "language / язык интерфейса: auto, ru, en")
		outPath        = flag.String("out", "awg-warp.conf", "output .conf path / путь для сохранения .conf")
		overwrite      = flag.Bool("overwrite", false, "overwrite output .conf instead of numbering (-1, -2, ...)")
		accountPath    = flag.String("account", "warp-account.json", "WARP account cache JSON (empty to disable)")
		freshReg       = flag.Bool("fresh", false, "register a fresh WARP account instead of reusing cache")
		rotateKey      = flag.Bool("rotate", false, "rotate key on existing WARP account (invalidates older configs)")
		proxyURL       = flag.String("proxy", "", "optional HTTP/SOCKS proxy for Cloudflare API registration")
		bypassMarkStr  = flag.String("bypass-mark", "", "Linux SO_MARK (e.g. 0xca6c) to bypass active VPN")
		checkNetwork   = flag.Bool("check-network", false, "check current Cloudflare route without registering or exporting")
		awgVersion     = flag.String("version", "2.0", "AmneziaWG config preset: 1.5, 2.0, 3.0, 3.1")
		i1Profile      = flag.String("i1", "", "I1 obfuscation profile: quic, dns, sip, raw, none, custom")
		i1Input        = flag.String("i1-text", "", "domain or text for I1 generation (e.g. vk.com)")
		awg30Random    = flag.Bool("awg30-random", false, "randomize AWG 3.0 padding/timing ranges")
		customI1       = flag.String("custom-i1", "", "custom I1 value (overrides -i1)")
		customI2       = flag.String("custom-i2", "", "custom I2 value")
		dnsFile        = flag.String("dns-file", dns.DefaultProvidersFile, "DNS providers JSON list path")
		mtuVal         = flag.Int("mtu", warp.TunnelMTU, "interface MTU")
		keepaliveVal   = flag.Int("keepalive", warp.KeepaliveSec, "PersistentKeepalive seconds (0 to omit)")
		allowedIPs     = flag.String("allowed-ips", "", "AllowedIPs (default 0.0.0.0/0 or dual-stack with -ipv6)")
		cpaVal         = flag.String("cpa", "", "AWG 3.0 ContentPaddingAddition (e.g. 27-97)")
		rekeyAfter     = flag.String("rekey-after", "", "AWG 3.0 RekeyAfterTime")
		rekeyTimeout   = flag.String("rekey-timeout", "", "AWG 3.0 RekeyTimeout")
		rejectAfter    = flag.String("reject-after", "", "AWG 3.0 RejectAfterTime")
		keepTimeout    = flag.String("keepalive-timeout", "", "AWG 3.0 KeepaliveTimeout")
		maxHandshakes  = flag.String("max-handshakes", "", "AWG 3.0 MaxHandshakeAttempts")
		randomTrailers = flag.Bool("random-trailers", false, "AWG 3.1 RandomTrailers = on")
		disableCookies = flag.Bool("disable-cookies", false, "AWG 3.1 DisableCookies = on")
		useIPv6        = flag.Bool("ipv6", false, "include IPv6 address and ::/0 route")
		samplePerPool  = flag.Int("sample", 4, "IPs to sample per WARP /24 subnet")
		workers        = flag.Int("workers", 16, "parallel endpoint scanner workers")
		allPorts       = flag.Bool("all-ports", false, "probe extended WARP UDP ports too")
		endpointArg    = flag.String("endpoint", "", "explicit Endpoint (IP:port), skips endpoint scan")
		scanNow        = flag.Bool("scan", false, "run endpoint scan in -yes non-interactive mode")
		dnsArg         = flag.String("dns", "", "explicit comma-separated DNS IPs, skips DNS scan")
		dnsServiceArg  = flag.String("dns-service", "", "DNS service grid (geohide, wlrus, dagami, malw, webshift, bezmezhau, cloudflare, all)")
		dnsProbes      = flag.Int("dns-probes", 4, "consecutive HTTPS probes per DNS server")
		compareDirect  = flag.Bool("compare-direct", false, "also test DNS directly for RU-only/Tunnel-only tags")
		scanIPv6       = flag.Bool("scan-ipv6", false, "also scan IPv6 (AAAA) DNS nodes and HTTPS reachability")
		extraTargets   = flag.String("targets", "", "extra endpoint IPs or IP:port pairs (comma-separated)")
		noSmoke        = flag.Bool("no-smoke", false, "skip final in-memory smoke test")
		nonInteractive = flag.Bool("yes", false, "non-interactive mode")
	)
	flag.Parse()

	activeLang = i18n.Detect(*langFlag)

	bypassMark, err := parseMarkChecked(*bypassMarkStr)
	if err != nil {
		fatalf("%s: %v", tr("неверный --bypass-mark", "invalid --bypass-mark"), err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *checkNetwork {
		meta, err := warp.CurrentTrace(ctx, bypassMark)
		if err != nil {
			fatalf("%s: %v", tr("не удалось проверить текущую сеть", "failed to inspect current network"), err)
		}
		fmt.Printf(tr("Текущая сеть · %s / %s · WARP=%s · %d ms\n", "Current network · %s / %s · WARP=%s · %d ms\n"),
			meta.Loc, meta.Colo, meta.Warp, meta.TraceMS)
		return
	}

	reader := bufio.NewReader(os.Stdin)
	if err := fileutil.CheckOutput(*outPath, *accountPath); err != nil {
		fatalf("%v", err)
	}
	if *samplePerPool < 1 || *samplePerPool > 254 {
		fatalf("--sample must be in 1..254")
	}
	if !*nonInteractive && !flagSet("version") {
		*awgVersion = promptAWGVersion(reader, *awgVersion)
	}
	if (*randomTrailers || *disableCookies) && *awgVersion != "3.1" {
		fatalf("RandomTrailers and DisableCookies require AWG 3.1")
	}
	if (*awg30Random || *cpaVal != "" || *rekeyAfter != "" || *rekeyTimeout != "" ||
		*rejectAfter != "" || *keepTimeout != "" || *maxHandshakes != "") &&
		*awgVersion != "3.0" && *awgVersion != "3.1" {
		fatalf("AWG timing and padding options require AWG 3.0 or 3.1")
	}

	fmt.Println(tr("=== warpforge: генератор AmneziaWG WARP конфигов ===", "=== warpforge: AmneziaWG WARP Config Generator ==="))
	if bypassMark == 0 {
		if active := detectActiveVPNInterfaces(); len(active) > 0 {
			fmt.Printf("\n"+tr("[!] Обнаружен активный VPN-интерфейс (%s).\n", "[!] Active VPN interface detected (%s).\n"), strings.Join(active, ", "))
			fmt.Println(tr(
				"    Чтобы сканировать напрямую, а не поверх него, выключите VPN или передайте: sudo ./warpforge --bypass-mark 0xca6c",
				"    To scan directly instead of tunneling over it, disable VPN or run: sudo ./warpforge --bypass-mark 0xca6c",
			))
		}
	}

	// 1. Local keygen + WARP registration (reusing existing cache unless -fresh or -rotate).
	fmt.Println("\n" + tr("[1/5] Подготовка / регистрация ключей Cloudflare WARP...", "[1/5] Loading / registering Cloudflare WARP keys..."))
	httpClient, err := warp.NewDirectHTTPClient(*proxyURL, bypassMark, 15*time.Second)
	if err != nil {
		fatalf("%s: %v", tr("ошибка HTTP-клиента", "HTTP client error"), err)
	}

	var acct warp.Account
	if *rotateKey {
		acct, err = warp.RotateOrRegister(ctx, httpClient, *accountPath, *freshReg)
	} else {
		acct, err = warp.LoadOrRegister(ctx, httpClient, *accountPath, *freshReg)
	}
	if err != nil {
		fatalf(
			tr(
				"не удалось подготовить WARP (%v). Если API Cloudflare заблокирован, передайте --proxy или --bypass-mark",
				"failed to prepare WARP (%v). If Cloudflare API is blocked, pass --proxy or --bypass-mark",
			),
			err,
		)
	}
	fmt.Printf(tr("  Ключи готовы | Адрес: %s | Аккаунт ID: %s\n", "  Keys ready | Address: %s | Account ID: %s\n"), acct.IPv4, acct.ID)

	obf, err := warp.PresetObfuscationWithInput(*awgVersion, *i1Profile, *i1Input, *awg30Random)
	if err != nil {
		fatalf("%s: %v", tr("ошибка параметров AWG", "AWG parameter error"), err)
	}
	if *customI1 != "" {
		obf.I1 = *customI1
		obf.Profile = "custom"
	}
	if *customI2 != "" {
		obf.I2 = *customI2
	}
	if *cpaVal != "" {
		obf.AWG30 = true
		obf.ContentPadding = *cpaVal
	}
	if *rekeyAfter != "" {
		obf.AWG30 = true
		obf.RekeyAfterTime = *rekeyAfter
	}
	if *rekeyTimeout != "" {
		obf.AWG30 = true
		obf.RekeyTimeout = *rekeyTimeout
	}
	if *rejectAfter != "" {
		obf.AWG30 = true
		obf.RejectAfterTime = *rejectAfter
	}
	if *keepTimeout != "" {
		obf.AWG30 = true
		obf.KeepaliveTimeout = *keepTimeout
	}
	if *maxHandshakes != "" {
		obf.AWG30 = true
		obf.MaxHandshakeAttempts = *maxHandshakes
	}
	if *randomTrailers {
		obf.AWG31 = true
		obf.RandomTrailers = true
	}
	if *disableCookies {
		obf.AWG31 = true
		obf.DisableCookies = true
	}
	fmt.Printf(tr("  Конфиг: AWG %s | profile=%s Jc=%d Jmin=%d Jmax=%d\n", "  Config: AWG %s | profile=%s Jc=%d Jmin=%d Jmax=%d\n"), obf.Version, obf.Profile, obf.Jc, obf.Jmin, obf.Jmax)

	// 2. Endpoint choice (no forced scan at startup).
	chosenEndpoint := strings.TrimSpace(*endpointArg)
	var extra []string
	if *extraTargets != "" {
		extra = strings.Split(*extraTargets, ",")
	}
	var epResults []warp.EndpointResult

	if chosenEndpoint == "" {
		doScan := *scanNow
		if !doScan && !*nonInteractive {
			choice := promptEndpointAction(reader)
			if choice == "scan" {
				doScan = true
			} else {
				chosenEndpoint = choice
			}
		} else if *nonInteractive {
			doScan = true
		}

		if doScan {
			fmt.Printf(tr("\n[2/5] Сканирование WARP-эндпоинтов (%d IP/подсеть, воркеров: %d)...\n", "\n[2/5] Scanning WARP endpoints (%d IPs/subnet, workers: %d)...\n"), *samplePerPool, *workers)
			var scanErr error
			epResults, scanErr = warp.ScanEndpoints(ctx, acct, obf, warp.ScanOptions{
				SamplePerPool: *samplePerPool,
				Workers:       *workers,
				Timeout:       3 * time.Second,
				PingCount:     5,
				AllPorts:      *allPorts,
				BypassMark:    bypassMark,
				ExtraTargets:  extra,
			}, nil)
			if scanErr != nil {
				fatalf("%s: %v", tr("скан эндпоинтов завершился с ошибкой", "endpoint scan failed"), scanErr)
			}

			printEndpointTable(epResults)
			if *nonInteractive {
				chosenEndpoint = epResults[0].Endpoint
			} else {
				chosenEndpoint = promptEndpointChoice(reader, epResults)
			}
		}
	} else {
		fmt.Printf(tr("\n[2/5] Используется указанный эндпоинт: %s\n", "\n[2/5] Using specified endpoint: %s\n"), chosenEndpoint)
	}

	// 3. DNS service grid choice & verification.
	catalog, err := dns.LoadProvidersChecked(*dnsFile)
	if err != nil && strings.TrimSpace(*dnsArg) == "" {
		fatalf("%v", err)
	}
	chosenEndpoint, chosenDNS := resolveDNSSelection(ctx, reader, acct, obf, chosenEndpoint, epResults, bypassMark, catalog, *dnsArg, *dnsServiceArg, *dnsProbes, *compareDirect, *scanIPv6, *nonInteractive)

	opts := config.RenderOptions{Endpoint: chosenEndpoint, DNS: chosenDNS, IPv6: *useIPv6,
		MTU: *mtuVal, Keepalive: *keepaliveVal, AllowedIPs: *allowedIPs}
	if err := opts.Validate(acct, obf); err != nil {
		fatalf("%v", err)
	}
	// 4. In-memory Smoke Test.
	if !*noSmoke {
		fmt.Printf(tr("\n[4/5] Финальная проверка связки (%s + DNS [%s]) в памяти...\n", "\n[4/5] In-memory smoke test (%s + DNS [%s])...\n"), chosenEndpoint, strings.Join(chosenDNS, ", "))
		if routeMeta, rerr := warp.CurrentTrace(ctx, bypassMark); rerr == nil {
			fmt.Printf(tr("  Текущая сеть: %s / %s | warp=%s (%dms)\n", "  Current route: %s / %s | warp=%s (%dms)\n"),
				routeMeta.Loc, routeMeta.Colo, routeMeta.Warp, routeMeta.TraceMS)
		}
		meta, checks, err := config.SmokeProfile(ctx, acct, obf, opts, bypassMark, *scanIPv6)
		if err != nil {
			fatalf("Smoke test: %v", err)
		} else {
			fmt.Printf("  WARP exit: ip=%s colo=%s loc=%s warp=%s (connect=%dms trace=%dms)\n",
				meta.ExitIP, meta.Colo, meta.Loc, meta.Warp, meta.ConnectMS, meta.TraceMS)
			reachable := false
			for _, c := range checks {
				printSmokeRow(c)
				reachable = reachable || c.Code > 0
			}
			if !reachable {
				fatalf("No smoke target reachable; use --no-smoke to export without testing")
			}
		}
	} else {
		fmt.Println(tr("\n[4/5] Smoke test пропущен (--no-smoke).", "\n[4/5] Smoke test skipped (--no-smoke)."))
	}

	// 5. Save .conf without overwriting existing profiles unless --overwrite is specified.
	cfgText := config.RenderAmneziaWG(acct, obf, opts)
	savedPath, err := fileutil.SaveConfig(*outPath, *accountPath, *overwrite, []byte(cfgText))
	if err != nil {
		fatalf("%s %s: %v", tr("ошибка записи", "failed to write"), *outPath, err)
	}
	fmt.Printf(tr("\n[5/5] Конфиг сохранён: %s\n", "\n[5/5] Config saved: %s\n"), savedPath)
	fmt.Printf("      AWG %s | Endpoint: %s | DNS: %s\n", obf.Version, chosenEndpoint, strings.Join(chosenDNS, ", "))
	if !*nonInteractive {
		pauseIfStandaloneConsole()
	}
}

func printSmokeRow(c config.SmokeResult) {
	if c.Err != "" {
		fmt.Printf(tr("  - %-16s -> ОШИБКА (%s): %s | DNS %dms\n", "  - %-16s -> ERROR (%s): %s | DNS %dms\n"),
			c.Target, c.Status, c.Err, c.DNSMS)
		return
	}
	extra := ""
	if c.Detail != "" {
		extra = " [" + c.Detail + "]"
	}
	srv := ""
	if c.DNSServer > 0 {
		srv = fmt.Sprintf(" (#%d)", c.DNSServer)
	}
	fmt.Printf("  - %-16s -> %-15s | %-14s HTTP %-3d | DNS %3dms%s | HTTPS %4dms%s\n",
		c.Target, c.Resolved, c.Status, c.Code, c.DNSMS, srv, c.RTTMs, extra)
}

func flagSet(name string) bool {
	found := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == name {
			found = true
		}
	})
	return found
}

func resolveDNSSelection(
	ctx context.Context,
	reader *bufio.Reader,
	acct warp.Account,
	obf warp.Obfuscation,
	endpoint string,
	epResults []warp.EndpointResult,
	bypassMark uint32,
	catalog []dns.ProviderSpec,
	dnsArg, dnsServiceArg string,
	dnsProbes int,
	compareDirect, scanIPv6, nonInteractive bool,
) (string, []string) {
	if strings.TrimSpace(dnsArg) != "" {
		var out []string
		for _, d := range strings.Split(dnsArg, ",") {
			if trimmed := strings.TrimSpace(d); trimmed != "" {
				out = append(out, trimmed)
			}
		}
		fmt.Printf(tr("\n[3/5] Используются указанные DNS: %s\n", "\n[3/5] Using specified DNS: %s\n"), strings.Join(out, ", "))
		return endpoint, out
	}

	fmt.Printf(tr("\n[3/5] Выбор DNS-сервиса (сетки) для проверки через %s:\n", "\n[3/5] Select DNS service grid to check via %s:\n"), endpoint)

	var targetProviders []dns.ProviderSpec
	svcQuery := strings.TrimSpace(dnsServiceArg)

	if svcQuery == "" && !nonInteractive {
		targetProviders = promptInitialServiceChoice(reader, catalog)
	} else if svcQuery != "" && !strings.EqualFold(svcQuery, "all") {
		for _, q := range strings.Split(svcQuery, ",") {
			p, ok := dns.FindProviderIn(catalog, q)
			if !ok {
				fatalf(tr("неизвестный DNS-сервис %q", "unknown DNS service %q"), q)
			}
			targetProviders = append(targetProviders, p)
		}
	}

	if len(targetProviders) == 0 {
		targetProviders = catalog
	}

	endpoint, dnsTun := connectWithEndpointFallback(ctx, reader, acct, obf, endpoint, epResults, bypassMark, nonInteractive)
	defer dnsTun.Close()

	nodeResults, err := dns.ScanProviders(ctx, dns.ScanOptions{
		Probes:          dnsProbes,
		Timeout:         3 * time.Second,
		Workers:         8,
		Tunnel:          dnsTun,
		DirectBypassMk:  bypassMark,
		CompareDirect:   compareDirect,
		ScanIPv6:        scanIPv6,
		CustomProviders: targetProviders,
	})
	if err != nil {
		fatalf("%s: %v", tr("ошибка скана DNS", "DNS scan error"), err)
	}

	services := dns.AggregateByService(targetProviders, nodeResults)
	selectable := printServiceTables(services)

	if len(selectable) == 0 {
		if nonInteractive {
			fatalf(tr("ни один из проверенных DNS-сервисов не ответил", "none of the checked DNS services responded"))
		}
		fmt.Println(tr("\n[!] Выбранный сервис сейчас недоступен. Запускаю скан по всем доступным сервисам...", "\n[!] Selected service is unreachable. Scanning all available services..."))
		allNodes, err := dns.ScanProviders(ctx, dns.ScanOptions{
			Probes:          dnsProbes,
			Timeout:         3 * time.Second,
			Workers:         8,
			Tunnel:          dnsTun,
			DirectBypassMk:  bypassMark,
			CompareDirect:   compareDirect,
			ScanIPv6:        scanIPv6,
			CustomProviders: catalog,
		})
		if err != nil {
			fatalf("%s: %v", tr("ошибка скана DNS", "DNS scan error"), err)
		}
		services = dns.AggregateByService(catalog, allNodes)
		selectable = printServiceTables(services)
	}

	if nonInteractive {
		return endpoint, pickDefaultServiceIPs(selectable)
	}
	if len(selectable) == 1 && len(targetProviders) == 1 {
		picked := pickDefaultServiceIPs(selectable)
		fmt.Printf(tr("\n  Выбрана сетка %s: %s\n", "\n  Selected grid %s: %s\n"), selectable[0].Label, strings.Join(picked, ", "))
		return endpoint, picked
	}
	return endpoint, promptServiceChoice(reader, selectable)
}

func connectWithEndpointFallback(
	ctx context.Context,
	reader *bufio.Reader,
	acct warp.Account,
	obf warp.Obfuscation,
	endpoint string,
	epResults []warp.EndpointResult,
	bypassMark uint32,
	nonInteractive bool,
) (string, *warp.Tunnel) {
	tried := map[string]bool{}
	nextAutoIdx := 0

	for {
		fmt.Printf(tr("  Проверка выбранных DNS внутри изолированного туннеля (%s)...\n", "  Probing selected DNS inside isolated tunnel (%s)...\n"), endpoint)
		tun, err := warp.ConnectTunnel(ctx, acct, obf, endpoint, bypassMark, nil, warp.TunnelMTU)
		if err == nil {
			return endpoint, tun
		}

		tried[endpoint] = true
		fmt.Printf(tr("\n[!] Не удалось установить handshake с %s: %v\n", "\n[!] Handshake failed with %s: %v\n"), endpoint, err)
		if strings.HasSuffix(endpoint, ":2408") {
			fmt.Println(tr(
				"    Подсказка: порт 2408 часто режется или нестабилен у провайдера — попробуйте другой эндпоинт или порт (500, 1701, 4500, --all-ports).",
				"    Tip: port 2408 is frequently throttled/filtered — try another endpoint or port (500, 1701, 4500, --all-ports).",
			))
		}

		if nonInteractive {
			foundNext := false
			for nextAutoIdx < len(epResults) {
				cand := epResults[nextAutoIdx].Endpoint
				nextAutoIdx++
				if !tried[cand] {
					endpoint = cand
					foundNext = true
					break
				}
			}
			if !foundNext {
				fatalf(tr("не удалось установить handshake ни с одним из эндпоинтов", "handshake failed with all tried endpoints"))
			}
			continue
		}

		if len(epResults) > 0 {
			endpoint = promptEndpointChoice(reader, epResults)
		} else {
			endpoint = promptManualEndpoint(reader)
		}
	}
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
		name := strings.ToLower(ifi.Name)
		if strings.HasPrefix(name, "awg") || strings.HasPrefix(name, "wg") || strings.HasPrefix(name, "tun") {
			active = append(active, ifi.Name)
			continue
		}
		// macOS keeps system utun interfaces UP with link-local addresses; require a routable IP.
		if strings.HasPrefix(name, "utun") && interfaceHasRoutableAddr(ifi) {
			active = append(active, ifi.Name)
		}
	}
	return active
}

func interfaceHasRoutableAddr(ifi net.Interface) bool {
	addrs, err := ifi.Addrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if isRoutableInterfaceIP(ip) {
			return true
		}
	}
	return false
}

func isRoutableInterfaceIP(ip net.IP) bool {
	return ip != nil &&
		!ip.IsUnspecified() &&
		!ip.IsLoopback() &&
		!ip.IsLinkLocalUnicast() &&
		!ip.IsLinkLocalMulticast() &&
		!ip.IsMulticast()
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
	if mark != 0 && !warp.CanSetMark() {
		return 0, fmt.Errorf("%s", tr(
			"нет прав на SO_MARK (CAP_NET_ADMIN): снимите «Обход через SO_MARK» или запустите через sudo -E",
			"missing SO_MARK permission (CAP_NET_ADMIN): disable SO_MARK bypass or run with sudo -E",
		))
	}
	return mark, nil
}

func fatalf(format string, args ...any) {
	prefix := tr("Ошибка: ", "Error: ")
	fmt.Fprintf(os.Stderr, prefix+format+"\n", args...)
	pauseIfStandaloneConsole()
	os.Exit(1)
}
