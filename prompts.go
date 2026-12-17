package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"warpforge/internal/config"
	"warpforge/internal/dns"
	"warpforge/internal/warp"
)

// One read at a time. Never interpret a closed pipe as an Enter key or as
// consent to start a scan. The CLI process exits on cancellation.
type prompter struct {
	ctx context.Context
	r   *bufio.Reader
}

func newPrompter(ctx context.Context, r io.Reader) *prompter {
	return &prompter{ctx: ctx, r: bufio.NewReader(r)}
}

func (p *prompter) line() (string, error) {
	if err := p.ctx.Err(); err != nil {
		return "", err
	}
	type answer struct {
		line string
		err  error
	}
	done := make(chan answer, 1)
	go func() {
		line, err := p.r.ReadString('\n')
		if errors.Is(err, io.EOF) {
			if strings.TrimSpace(line) != "" {
				err = nil
			} else {
				err = errors.New(tr("ввод завершён, используйте --yes для запуска без диалога", "input closed, use --yes for non-interactive mode"))
			}
		}
		done <- answer{strings.TrimSpace(line), err}
	}()
	select {
	case <-p.ctx.Done():
		return "", p.ctx.Err()
	case a := <-done:
		return a.line, a.err
	}
}

func promptAWGVersion(r *prompter, def string) (string, error) {
	fmt.Println(tr("\nВыберите тип конфига AmneziaWG (не для обычного WireGuard!):", "\nSelect AmneziaWG config type (requires AmneziaWG, not plain WireGuard!):"))
	fmt.Println(tr("  [1] WARP 1.5 (S1/S2 + I1 | клиент AmneziaWG 1.0+)", "  [1] WARP 1.5 (S1/S2 + I1 | AmneziaWG client 1.0+)"))
	fmt.Println(tr("  [2] WARP 2.0 (S1..S4 + динамический QUIC I1 | AmneziaWG 2.0+)", "  [2] WARP 2.0 (S1..S4 + dynamic QUIC I1 | AmneziaWG 2.0+)"))
	fmt.Println(tr("  [3] WARP 3.0 (SIP I1/I2 + ContentPaddingAddition | AmneziaWG 3.0+)", "  [3] WARP 3.0 (SIP I1/I2 + ContentPaddingAddition | AmneziaWG 3.0+)"))
	fmt.Println(tr("  [4] WARP 3.1 (AWG 3.0 + RandomTrailers + DisableCookies | AmneziaWG 3.1+)", "  [4] WARP 3.1 (AWG 3.0 + RandomTrailers + DisableCookies | AmneziaWG 3.1+)"))
	for {
		fmt.Printf(tr("Тип конфига [1-4] (Enter = %s): ", "Config type [1-4] (Enter = %s): "), def)
		line, err := r.line()
		if err != nil {
			return "", err
		}
		switch line {
		case "":
			return def, nil
		case "1", "1.5":
			return warp.VersionAWG15, nil
		case "2", "2.0":
			return warp.VersionAWG20, nil
		case "3", "3.0":
			return warp.VersionAWG30, nil
		case "4", "3.1":
			return warp.VersionAWG31, nil
		default:
			fmt.Println(tr("Введите 1, 2, 3 или 4.", "Enter 1, 2, 3, or 4."))
		}
	}
}

func promptEndpointAction(r *prompter) (string, error) {
	fmt.Println(tr("\nВыберите узел перед регистрацией", "\nSelect an endpoint before registration"))
	fmt.Println(tr("  [s] Просканировать пулы WARP (по желанию)", "  [s] Scan WARP pools (optional)"))
	fmt.Println(tr("  или введите готовый Endpoint вручную (например 162.159.192.248:2408)", "  or enter an Endpoint manually (e.g. 162.159.192.248:2408)"))
	for {
		fmt.Print(tr("Действие [s / IP:port]: ", "Choice [s / IP:port]: "))
		line, err := r.line()
		if err != nil {
			return "", err
		}
		if strings.EqualFold(line, "s") {
			return "", nil
		}
		if config.ValidateEndpoint(line) == nil {
			return line, nil
		}
		fmt.Println(tr("Введите 's' для скана или адрес в формате IP:port.", "Enter 's' to scan or an IP:port address."))
	}
}

func resolveDNSSelection(ctx context.Context, reader *prompter, acct warp.Account, obf warp.Obfuscation, endpoint string, epResults []warp.EndpointResult, bypassMark uint32, catalog []dns.ProviderSpec, dnsProbes, mtu int, compareDirect, nonInteractive, selected bool) (string, []string, error) {
	fmt.Printf(tr("[3/5] Проверка DNS через %s\n", "[3/5] DNS checks via %s\n"), endpoint)
	if !selected && !nonInteractive {
		providers, err := promptInitialServiceChoice(reader, catalog)
		if err != nil {
			return "", nil, err
		}
		if len(providers) > 0 {
			catalog = providers
		}
	}
	endpoint, tun, err := connectWithEndpointFallback(ctx, reader, acct, obf, endpoint, epResults, bypassMark, mtu, nonInteractive)
	if err != nil {
		return "", nil, err
	}
	defer tun.Close()
	results, err := dns.ScanProviders(ctx, dns.ScanOptions{
		Probes: dnsProbes, Timeout: 3 * time.Second, Workers: 8, Tunnel: tun,
		DirectBypassMk: bypassMark, CompareDirect: compareDirect, CustomProviders: catalog,
	})
	if err != nil {
		return "", nil, err
	}
	selectable := printServiceTables(dns.AggregateByService(catalog, results))
	if len(selectable) == 0 {
		return "", nil, errors.New(tr("ни один из выбранных DNS-сервисов не прошёл проверку", "none of the selected DNS services passed"))
	}
	if nonInteractive || len(selectable) == 1 && len(catalog) == 1 {
		ips := pickDefaultServiceIPs(selectable)
		fmt.Printf("  DNS: %s\n", strings.Join(ips, ", "))
		return endpoint, ips, nil
	}
	ips, err := promptServiceChoice(reader, selectable)
	return endpoint, ips, err
}

func connectWithEndpointFallback(
	ctx context.Context,
	reader *prompter,
	acct warp.Account,
	obf warp.Obfuscation,
	endpoint string,
	epResults []warp.EndpointResult,
	bypassMark uint32, mtu int,
	nonInteractive bool,
) (string, *warp.Tunnel, error) {
	tried := map[string]bool{}
	nextAutoIdx := 0

	for {
		fmt.Printf(tr("  Проверка выбранных DNS внутри изолированного туннеля (%s)...\n", "  Probing selected DNS inside isolated tunnel (%s)...\n"), endpoint)
		tun, err := warp.ConnectTunnel(ctx, acct, obf, endpoint, bypassMark, nil, mtu)
		if err == nil {
			return endpoint, tun, nil
		}

		if ctx.Err() != nil {
			return "", nil, ctx.Err()
		}
		if !errors.Is(err, warp.ErrHandshakeTimeout) {
			return "", nil, err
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
				return "", nil, fmt.Errorf("%s: %w", tr("узлы недоступны", "no endpoint available"), err)
			}
			continue
		}

		if len(epResults) > 0 {
			endpoint, err = promptEndpointChoice(reader, epResults)
		} else {
			endpoint, err = promptManualEndpoint(reader)
		}
		if err != nil {
			return "", nil, err
		}
	}
}

func promptManualEndpoint(r *prompter) (string, error) {
	for {
		fmt.Print(tr("\nВведите другой Endpoint (IP:port): ", "\nEnter another Endpoint (IP:port): "))
		line, err := r.line()
		if err != nil {
			return "", err
		}
		if config.ValidateEndpoint(line) == nil {
			return line, nil
		}
		fmt.Println(tr("Укажите адрес в формате IP:port.", "Enter an address in IP:port format."))
	}
}

func promptInitialServiceChoice(r *prompter, catalog []dns.ProviderSpec) ([]dns.ProviderSpec, error) {
	fmt.Println(tr("  [ 0] Просканировать ВСЕ доступные сервисы и выбрать из живых", "  [ 0] Scan ALL available services and pick from healthy ones"))
	for i, p := range catalog {
		kind := "SmartDNS"
		if p.IsStandard {
			kind = tr("Standard (без обхода геоблоков)", "Standard (no geo-bypass)")
		} else if len(p.StaticIPs) > 0 {
			kind = fmt.Sprintf(tr("SmartDNS, сетка из %d узлов", "SmartDNS, %d-node grid"), len(p.StaticIPs))
		}
		if p.KnownNote != "" {
			kind += ", " + p.KnownNote
		}
		fmt.Printf("  [%2d] %-18s (%s)\n", i+1, p.Label, kind)
	}

	for {
		fmt.Printf(tr("\nВыберите сервис [0-%d] (можно несколько через запятую): ", "\nSelect service [0-%d] (comma-separated): "), len(catalog))
		line, err := r.line()
		if err != nil {
			return nil, err
		}
		if line == "0" {
			return nil, nil
		}
		var picked []dns.ProviderSpec
		seen := map[int]bool{}
		valid := true
		for _, part := range strings.Split(line, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			idx, err := strconv.Atoi(part)
			if err != nil || idx < 1 || idx > len(catalog) {
				valid = false
				break
			}
			if !seen[idx] {
				picked = append(picked, catalog[idx-1])
				seen[idx] = true
			}
		}
		if valid && len(picked) > 0 {
			return picked, nil
		}
		fmt.Println(tr("Некорректный ввод. Укажите 0 для полного скана или номер(а) сервиса.", "Invalid input. Enter 0 for a full scan or service number(s)."))
	}
}

func dnsComparison(n dns.ProbeResult) string {
	if !n.DirectTested {
		return ""
	}
	current := tr("нет ответа", "no reply")
	if n.ReachableDirect {
		current = fmt.Sprintf("%d ms", n.DirectLatency.Milliseconds())
	}
	tunnel := fmt.Sprintf("%d/%d", n.DNSOK, n.DNSTotal)
	if n.DNSOK > 0 {
		tunnel += fmt.Sprintf(" · %d ms", n.WebLatency.Milliseconds())
	}
	return fmt.Sprintf("       %s · WARP %s · %s %s\n", n.IP, tunnel,
		tr("текущая сеть (1 запрос)", "current network (1 query)"), current)
}

func printServiceTables(services []dns.ServiceResult) []dns.ServiceResult {
	order := []dns.Category{
		dns.CatSmartIPv4,
		dns.CatSmartDualStack,
		dns.CatStandard,
		dns.CatSmartPartial,
		dns.CatUnavailable,
	}

	var selectable []dns.ServiceResult
	for _, cat := range order {
		var group []dns.ServiceResult
		for _, s := range services {
			if s.Category == cat {
				group = append(group, s)
			}
		}
		if len(group) == 0 {
			continue
		}

		fmt.Printf("\n--- %s ---\n", cat)
		for _, s := range group {
			totalNodes := len(s.HealthyIPs) + len(s.DeadIPs)
			if cat == dns.CatUnavailable || len(s.HealthyIPs) == 0 {
				fmt.Printf(tr("  [-] %-18s | живых: 0/%d | %s\n", "  [-] %-18s | healthy: 0/%d | %s\n"), s.Label, totalNodes, strings.Join(s.Tags, ", "))
				for _, node := range s.Nodes {
					fmt.Print(dnsComparison(node))
				}
				continue
			}
			selectable = append(selectable, s)
			idx := len(selectable)
			stab := "-"
			if s.DNSTotal > 0 {
				stab = fmt.Sprintf("DNS %d/%d", s.DNSOK, s.DNSTotal)
			}
			if s.StabilityTotal > 0 {
				stab += fmt.Sprintf(" · 2xx %d/%d · HTTP %d/%d (%dms)", s.StabilityOK, s.StabilityTotal, s.StabilityReached, s.StabilityTotal, s.AvgHTTPSLatency.Milliseconds())
			}
			fmt.Printf(tr("  [%2d] %-18s | узлов: %d/%d | web=%4dms | stab=%-15s | exit=%-9s | %s\n", "  [%2d] %-18s | nodes: %d/%d | web=%4dms | stab=%-15s | exit=%-9s | %s\n"),
				idx,
				s.Label,
				len(s.HealthyIPs),
				totalNodes,
				s.AvgWebLatency.Milliseconds(),
				stab,
				s.ExitSummary,
				strings.Join(s.Tags, ", "),
			)
			fmt.Printf(tr("       Живая сетка: %s\n", "       Healthy grid: %s\n"), strings.Join(s.HealthyIPs, ", "))
			for _, node := range s.Nodes {
				fmt.Print(dnsComparison(node))
			}
			if len(s.DeadIPs) > 0 {
				fmt.Printf(tr("       Исключены мёртвые узлы: %s\n", "       Excluded dead nodes: %s\n"), strings.Join(s.DeadIPs, ", "))
			}
		}
	}
	return selectable
}

func pickDefaultServiceIPs(selectable []dns.ServiceResult) []string {
	for _, cat := range []dns.Category{dns.CatSmartIPv4, dns.CatSmartDualStack, dns.CatStandard, dns.CatSmartPartial} {
		for _, s := range selectable {
			if s.Category == cat && len(s.HealthyIPs) > 0 {
				return s.HealthyIPs
			}
		}
	}
	return nil
}

func promptServiceChoice(r *prompter, selectable []dns.ServiceResult) ([]string, error) {
	if len(selectable) == 0 {
		return nil, errors.New("no DNS services available")
	}
	for {
		fmt.Printf(tr("\nВыберите номер(а) сервиса через запятую [1-%d] (Enter = 1, или введите свои IP): ", "\nSelect service number(s) comma-separated [1-%d] (Enter = 1, or custom IPs): "), len(selectable))
		line, err := r.line()
		if err != nil {
			return nil, err
		}
		if line == "" {
			return pickDefaultServiceIPs(selectable), nil
		}
		var out []string
		seen := make(map[string]bool)
		addIP := func(ip string) {
			if !seen[ip] {
				seen[ip] = true
				out = append(out, ip)
			}
		}
		valid := true
		for _, p := range strings.Split(line, ",") {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			if idx, err := strconv.Atoi(p); err == nil {
				if idx >= 1 && idx <= len(selectable) {
					for _, ip := range selectable[idx-1].HealthyIPs {
						addIP(ip)
					}
					continue
				}
				valid = false
				break
			}
			if _, err := config.NormalizeDNS([]string{p}); err == nil {
				addIP(p)
				continue
			}
			valid = false
			break
		}
		if valid && len(out) > 0 {
			return config.NormalizeDNS(out)
		}
		fmt.Println(tr("Некорректный ввод. Например: 1 или 1,2 или 1.1.1.1,1.0.0.1", "Invalid input. E.g. 1, 1,2, or 1.1.1.1,1.0.0.1"))
	}
}

func printEndpointTable(results []warp.EndpointResult) {
	fmt.Printf(tr("\nНайдено рабочих эндпоинтов: %d\n", "\nWorking endpoints found: %d\n"), len(results))
	fmt.Printf("%-4s %-22s %-8s %-7s %-6s %-6s %s\n", "#", "ENDPOINT", "PING", "LOSS", "NODE", "LOC", "EXIT IP")
	fmt.Println(strings.Repeat("-", 72))
	limit := min(len(results), 30)
	for i := 0; i < limit; i++ {
		r := results[i]
		fmt.Printf("%-4d %-22s %-8s %-7s %-6s %-6s %s\n",
			i+1,
			r.Endpoint,
			fmt.Sprintf("%dms", r.RTT.Milliseconds()),
			fmt.Sprintf("%.0f%%", r.Loss*100),
			r.Colo,
			r.Loc,
			r.ExitIP,
		)
	}
	if len(results) > limit {
		fmt.Printf(tr("... показаны первые %d из %d\n", "... showing first %d of %d\n"), limit, len(results))
	}
}

func promptEndpointChoice(r *prompter, results []warp.EndpointResult) (string, error) {
	if len(results) == 0 {
		return "", errors.New("no endpoints available")
	}
	for {
		fmt.Printf(tr("\nВыберите номер эндпоинта [1-%d] (Enter = 1, или введите IP:port вручную): ", "\nSelect endpoint number [1-%d] (Enter = 1, or enter IP:port): "), len(results))
		line, err := r.line()
		if err != nil {
			return "", err
		}
		if line == "" {
			return results[0].Endpoint, nil
		}
		if idx, err := strconv.Atoi(line); err == nil && idx >= 1 && idx <= len(results) {
			return results[idx-1].Endpoint, nil
		}
		if config.ValidateEndpoint(line) == nil {
			return line, nil
		}
		fmt.Println(tr("Некорректный ввод. Укажите номер из таблицы или IP:port.", "Invalid input. Enter a row number or IP:port."))
	}
}
