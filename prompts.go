package main

import (
	"bufio"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"warpforge/internal/dns"
	"warpforge/internal/warp"
)

func promptAWGVersion(r *bufio.Reader, def string) string {
	fmt.Println(tr("\nВыберите тип конфига AmneziaWG (не для обычного WireGuard!):", "\nSelect AmneziaWG config type (requires AmneziaWG, not plain WireGuard!):"))
	fmt.Println(tr("  [1] WARP 1.5 (S1/S2 + I1 | клиент AmneziaWG 1.0+)", "  [1] WARP 1.5 (S1/S2 + I1 | AmneziaWG client 1.0+)"))
	fmt.Println(tr("  [2] WARP 2.0 (S1..S4 + динамический QUIC I1 | AmneziaWG 2.0+)", "  [2] WARP 2.0 (S1..S4 + dynamic QUIC I1 | AmneziaWG 2.0+)"))
	fmt.Println(tr("  [3] WARP 3.0 (SIP I1/I2 + ContentPaddingAddition | AmneziaWG 3.0+)", "  [3] WARP 3.0 (SIP I1/I2 + ContentPaddingAddition | AmneziaWG 3.0+)"))
	fmt.Println(tr("  [4] WARP 3.1 (AWG 3.0 + RandomTrailers + DisableCookies | AmneziaWG 3.1+)", "  [4] WARP 3.1 (AWG 3.0 + RandomTrailers + DisableCookies | AmneziaWG 3.1+)"))
	for {
		fmt.Printf(tr("Тип конфига [1-4] (Enter = %s): ", "Config type [1-4] (Enter = %s): "), def)
		line, _ := r.ReadString('\n')
		line = strings.TrimSpace(line)
		switch line {
		case "":
			return def
		case "1", "1.5":
			return warp.VersionAWG15
		case "2", "2.0":
			return warp.VersionAWG20
		case "3", "3.0":
			return warp.VersionAWG30
		case "4", "3.1":
			return warp.VersionAWG31
		default:
			fmt.Println(tr("Введите 1, 2, 3 или 4.", "Enter 1, 2, 3, or 4."))
		}
	}
}

func promptEndpointAction(r *bufio.Reader) string {
	fmt.Println(tr("\n[2/5] Выбор эндпоинта:", "\n[2/5] Endpoint selection:"))
	fmt.Println(tr("  [s] Просканировать пулы WARP (по желанию)", "  [s] Scan WARP pools (optional)"))
	fmt.Println(tr("  или введите готовый Endpoint вручную (например 162.159.192.248:2408)", "  or enter an Endpoint manually (e.g. 162.159.192.248:2408)"))
	for {
		fmt.Print(tr("Действие [s / IP:port]: ", "Choice [s / IP:port]: "))
		line, _ := r.ReadString('\n')
		line = strings.TrimSpace(line)
		if line == "" || strings.EqualFold(line, "s") {
			return "scan"
		}
		if strings.Contains(line, ":") {
			return line
		}
		fmt.Println(tr("Введите 's' для скана или адрес в формате IP:port.", "Enter 's' to scan or an IP:port address."))
	}
}

func promptManualEndpoint(r *bufio.Reader) string {
	for {
		fmt.Print(tr("\nВведите другой Endpoint (IP:port): ", "\nEnter another Endpoint (IP:port): "))
		line, _ := r.ReadString('\n')
		line = strings.TrimSpace(line)
		if strings.Contains(line, ":") {
			return line
		}
		fmt.Println(tr("Укажите адрес в формате IP:port.", "Enter an address in IP:port format."))
	}
}

func promptInitialServiceChoice(r *bufio.Reader, catalog []dns.ProviderSpec) []dns.ProviderSpec {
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
		fmt.Printf(tr("\nВыберите сервис [0-%d] (Enter = 0, или несколько через запятую): ", "\nSelect service [0-%d] (Enter = 0, or comma-separated): "), len(catalog))
		line, _ := r.ReadString('\n')
		line = strings.TrimSpace(line)
		if line == "" || line == "0" {
			return nil
		}
		var picked []dns.ProviderSpec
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
			picked = append(picked, catalog[idx-1])
		}
		if valid && len(picked) > 0 {
			return picked
		}
		fmt.Println(tr("Некорректный ввод. Укажите 0 для полного скана или номер(а) сервиса.", "Invalid input. Enter 0 for a full scan or service number(s)."))
	}
}

func printServiceTables(services []dns.ServiceResult) []dns.ServiceResult {
	order := []dns.Category{
		dns.CatSmartIPv4,
		dns.CatSmartDualStack,
		dns.CatSmartPartial,
		dns.CatStandard,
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
			totalNodes := len(s.HealthyIPs) + len(s.DeadIPs) + len(s.HealthyV6IPs) + len(s.DeadV6IPs)
			if cat == dns.CatUnavailable {
				fmt.Printf(tr("  [-] %-18s | живых: 0/%d | %s\n", "  [-] %-18s | healthy: 0/%d | %s\n"), s.Label, totalNodes, strings.Join(s.Tags, ", "))
				continue
			}
			selectable = append(selectable, s)
			idx := len(selectable)
			stab := "-"
			if s.StabilityTotal > 0 {
				stab = fmt.Sprintf("%d/%d (%dms)", s.StabilityOK, s.StabilityTotal, s.AvgHTTPSLatency.Milliseconds())
			}
			fmt.Printf(tr("  [%2d] %-18s | узлов: %d/%d | web=%4dms | stab=%-15s | exit=%-9s | %s\n", "  [%2d] %-18s | nodes: %d/%d | web=%4dms | stab=%-15s | exit=%-9s | %s\n"),
				idx,
				s.Label,
				len(s.HealthyIPs)+len(s.HealthyV6IPs),
				totalNodes,
				s.AvgWebLatency.Milliseconds(),
				stab,
				s.ExitSummary,
				strings.Join(s.Tags, ", "),
			)
			if len(s.HealthyIPs) > 0 {
				fmt.Printf(tr("       Живая сетка: %s\n", "       Healthy grid: %s\n"), strings.Join(s.HealthyIPs, ", "))
			}
			if len(s.DeadIPs) > 0 {
				fmt.Printf(tr("       Исключены мёртвые узлы: %s\n", "       Excluded dead nodes: %s\n"), strings.Join(s.DeadIPs, ", "))
			}
			if s.StabilityTotalV6 > 0 || (s.ExitSummaryV6 != "" && s.ExitSummaryV6 != "-") {
				stabV6 := "-"
				if s.StabilityTotalV6 > 0 {
					stabV6 = fmt.Sprintf("%d/%d (%dms)", s.StabilityOKV6, s.StabilityTotalV6, s.AvgHTTPSLatencyV6.Milliseconds())
				}
				fmt.Printf("       IPv6 HTTPS: stab=%-15s | exit=%s\n", stabV6, s.ExitSummaryV6)
			}
			if len(s.HealthyV6IPs) > 0 {
				fmt.Printf(tr("       Живая сетка IPv6: %s\n", "       Healthy IPv6 grid: %s\n"), strings.Join(s.HealthyV6IPs, ", "))
			}
			if len(s.DeadV6IPs) > 0 {
				fmt.Printf(tr("       Исключены мёртвые IPv6: %s\n", "       Excluded dead IPv6: %s\n"), strings.Join(s.DeadV6IPs, ", "))
			}
		}
	}
	return selectable
}

func pickDefaultServiceIPs(selectable []dns.ServiceResult) []string {
	for _, s := range selectable {
		if s.Category == dns.CatSmartIPv4 && len(s.HealthyIPs) > 0 {
			return s.HealthyIPs
		}
	}
	if len(selectable) > 0 {
		if len(selectable[0].HealthyIPs) > 0 {
			return selectable[0].HealthyIPs
		}
		if len(selectable[0].HealthyV6IPs) > 0 {
			return selectable[0].HealthyV6IPs
		}
	}
	return []string{"1.1.1.1", "1.0.0.1"}
}

func promptServiceChoice(r *bufio.Reader, selectable []dns.ServiceResult) []string {
	if len(selectable) == 0 {
		return []string{"1.1.1.1", "1.0.0.1"}
	}
	for {
		fmt.Printf(tr("\nВыберите номер(а) сервиса через запятую [1-%d] (Enter = 1, или введите свои IP): ", "\nSelect service number(s) comma-separated [1-%d] (Enter = 1, or custom IPs): "), len(selectable))
		line, _ := r.ReadString('\n')
		line = strings.TrimSpace(line)
		if line == "" {
			return pickDefaultServiceIPs(selectable)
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
					picked := selectable[idx-1].HealthyIPs
					if len(picked) == 0 {
						picked = selectable[idx-1].HealthyV6IPs
					}
					for _, ip := range picked {
						addIP(ip)
					}
					continue
				}
				valid = false
				break
			}
			if addr, err := netip.ParseAddr(p); err == nil {
				addIP(addr.String())
				continue
			}
			valid = false
			break
		}
		if valid && len(out) > 0 {
			return out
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

func promptEndpointChoice(r *bufio.Reader, results []warp.EndpointResult) string {
	for {
		fmt.Printf(tr("\nВыберите номер эндпоинта [1-%d] (Enter = 1, или введите IP:port вручную): ", "\nSelect endpoint number [1-%d] (Enter = 1, or enter IP:port): "), len(results))
		line, _ := r.ReadString('\n')
		line = strings.TrimSpace(line)
		if line == "" {
			return results[0].Endpoint
		}
		if idx, err := strconv.Atoi(line); err == nil && idx >= 1 && idx <= len(results) {
			return results[idx-1].Endpoint
		}
		if strings.Contains(line, ":") {
			return line
		}
		fmt.Println(tr("Некорректный ввод. Укажите номер из таблицы или IP:port.", "Invalid input. Enter a row number or IP:port."))
	}
}
