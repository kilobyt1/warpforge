package dns

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"warpforge/internal/dnswire"
	"warpforge/internal/warp"
)

// Category classifies DNS services by behavior and compatibility instead of mixing them.
type Category string

const (
	CatStandard       Category = "Standard (no geo-bypass)"
	CatSmartIPv4      Category = "SmartDNS [IPv4-clean]"
	CatSmartDualStack Category = "SmartDNS [IPv6/AAAA]"
	CatSmartPartial   Category = "SmartDNS [Partial/Special]"
	CatUnavailable    Category = "Unavailable / DoH-only"
)

// ProbeResult captures a single DNS node's behavior, coverage, exit region, and stability.
type ProbeResult struct {
	IP                string
	ProviderKey       string
	Provider          string
	Category          Category
	Tags              []string
	WebLatency        time.Duration
	ExitLoc           string
	ExitColo          string
	ExitIP            string
	ExitLocV6         string
	ExitColoV6        string
	HasAAAA           bool
	ProxiesGemini     bool
	ProxiesDailyAPI   bool
	ProxiesGeminiV6   bool
	ProxiesDailyV6    bool
	CloudcodeDirect   bool
	StabilityOK       int
	StabilityTotal    int
	AvgHTTPSLatency   time.Duration
	StabilityOKV6     int
	StabilityTotalV6  int
	AvgHTTPSLatencyV6 time.Duration
	DirectTested      bool
	DirectLatency     time.Duration
	ReachableDirect   bool
	ReachableTunnel   bool
	Error             string
}

// ServiceResult aggregates all probed nodes for a single DNS service grid.
type ServiceResult struct {
	Key               string
	Label             string
	Category          Category
	HealthyIPs        []string
	DeadIPs           []string
	HealthyV6IPs      []string
	DeadV6IPs         []string
	Nodes             []ProbeResult
	AvgWebLatency     time.Duration
	AvgHTTPSLatency   time.Duration
	StabilityOK       int
	StabilityTotal    int
	ExitSummary       string
	AvgHTTPSLatencyV6 time.Duration
	StabilityOKV6     int
	StabilityTotalV6  int
	ExitSummaryV6     string
	Tags              []string
}

// DialFunc dials TCP or UDP (through netstack tunnel or host socket).
type DialFunc = dnswire.DialFunc

// ScanOptions configures DNS scanning.
type ScanOptions struct {
	Probes          int
	Timeout         time.Duration
	Workers         int
	Tunnel          *warp.Tunnel
	DirectBypassMk  uint32
	CompareDirect   bool
	ScanIPv6        bool
	CustomProviders []ProviderSpec
}

// ScanProviders tests standard and SmartDNS servers and returns per-node probe results.
func ScanProviders(ctx context.Context, opts ScanOptions) ([]ProbeResult, error) {
	if opts.Probes <= 0 {
		opts.Probes = 4
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 3 * time.Second
	}
	if opts.Workers <= 0 {
		opts.Workers = 8
	}

	providers := opts.CustomProviders
	if len(providers) == 0 {
		providers = DefaultProviders
	}

	directDial := hostDialer(opts.DirectBypassMk)
	tunnelDial := directDial
	if opts.Tunnel != nil {
		tunnelDial = opts.Tunnel.Net().DialContext
	}

	type job struct {
		provider ProviderSpec
		ip       string
	}

	var jobs []job
	for _, p := range providers {
		ips := p.StaticIPs
		if len(ips) == 0 && p.Host != "" {
			resolved := resolveViaResolvers(ctx, tunnelDial, p.Host, opts.Timeout, opts.ScanIPv6)
			if len(resolved) == 0 && opts.Tunnel != nil && opts.CompareDirect {
				resolved = resolveViaResolvers(ctx, directDial, p.Host, opts.Timeout, opts.ScanIPv6)
			}
			ips = resolved
		}
		if len(ips) == 0 {
			jobs = append(jobs, job{provider: p, ip: ""})
			continue
		}
		for _, ip := range ips {
			if !opts.ScanIPv6 && isIPv6Addr(ip) {
				continue
			}
			jobs = append(jobs, job{provider: p, ip: ip})
		}
	}

	jobCh := make(chan job, len(jobs))
	for _, j := range jobs {
		jobCh <- j
	}
	close(jobCh)

	var (
		mu      sync.Mutex
		results []ProbeResult
		wg      sync.WaitGroup
	)

	for w := 0; w < opts.Workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobCh {
				if ctx.Err() != nil {
					return
				}
				if j.ip == "" {
					mu.Lock()
					results = append(results, ProbeResult{
						IP:          "-",
						ProviderKey: j.provider.Key,
						Provider:    j.provider.Label,
						Category:    CatUnavailable,
						Tags:        []string{"NO_A_RECORD"},
						Error:       "could not resolve provider hostname",
					})
					mu.Unlock()
					continue
				}
				res := probeSingleIP(ctx, j.provider, j.ip, tunnelDial, directDial, opts)
				mu.Lock()
				results = append(results, res)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sortResults(results)
	return results, nil
}

// AggregateByService groups per-node probes into selectable service grids, excluding dead IPs from HealthyIPs.
func AggregateByService(providers []ProviderSpec, nodes []ProbeResult) []ServiceResult {
	if len(providers) == 0 {
		providers = DefaultProviders
	}
	byKey := make(map[string][]ProbeResult)
	for _, n := range nodes {
		k := n.ProviderKey
		if k == "" {
			k = n.Provider
		}
		byKey[k] = append(byKey[k], n)
	}

	var out []ServiceResult
	seenKeys := make(map[string]bool)
	process := func(key, label string, group []ProbeResult) {
		if len(group) == 0 {
			return
		}
		sortResults(group)
		sr := ServiceResult{
			Key:   key,
			Label: label,
			Nodes: group,
		}

		var webSum, httpsSum, v6Sum time.Duration
		var webCnt, httpsCnt, v6Cnt int
		bestCat := CatUnavailable
		catRank := categoryOrder()
		exitSet := make(map[string]bool)
		exitV6Set := make(map[string]bool)
		tagSet := make(map[string]bool)

		for _, n := range group {
			if n.Category == CatUnavailable {
				if n.IP != "" && n.IP != "-" {
					if isIPv6Addr(n.IP) {
						sr.DeadV6IPs = append(sr.DeadV6IPs, n.IP)
					} else {
						sr.DeadIPs = append(sr.DeadIPs, n.IP)
					}
				}
				continue
			}
			if isIPv6Addr(n.IP) {
				sr.HealthyV6IPs = append(sr.HealthyV6IPs, n.IP)
			} else {
				sr.HealthyIPs = append(sr.HealthyIPs, n.IP)
			}
			if catRank[n.Category] < catRank[bestCat] {
				bestCat = n.Category
			}
			if n.WebLatency > 0 {
				webSum += n.WebLatency
				webCnt++
			}
			if n.StabilityTotal > 0 {
				sr.StabilityOK += n.StabilityOK
				sr.StabilityTotal += n.StabilityTotal
			}
			if n.AvgHTTPSLatency > 0 {
				httpsSum += n.AvgHTTPSLatency
				httpsCnt++
			}
			if n.StabilityTotalV6 > 0 {
				sr.StabilityOKV6 += n.StabilityOKV6
				sr.StabilityTotalV6 += n.StabilityTotalV6
			}
			if n.AvgHTTPSLatencyV6 > 0 {
				v6Sum += n.AvgHTTPSLatencyV6
				v6Cnt++
			}
			if n.ExitLoc != "" {
				ex := n.ExitLoc
				if n.ExitColo != "" {
					ex += "/" + n.ExitColo
				}
				exitSet[ex] = true
			}
			if n.ExitLocV6 != "" {
				ex := n.ExitLocV6
				if n.ExitColoV6 != "" {
					ex += "/" + n.ExitColoV6
				}
				exitV6Set[ex] = true
			}
			for _, t := range n.Tags {
				if !tagSet[t] {
					tagSet[t] = true
					sr.Tags = append(sr.Tags, t)
				}
			}
		}

		if len(sr.HealthyIPs) == 0 && len(sr.HealthyV6IPs) == 0 {
			sr.Category = CatUnavailable
			for _, n := range group {
				for _, t := range n.Tags {
					if !tagSet[t] {
						tagSet[t] = true
						sr.Tags = append(sr.Tags, t)
					}
				}
			}
		} else {
			sr.Category = bestCat
		}

		if webCnt > 0 {
			sr.AvgWebLatency = webSum / time.Duration(webCnt)
		}
		if httpsCnt > 0 {
			sr.AvgHTTPSLatency = httpsSum / time.Duration(httpsCnt)
		}
		if v6Cnt > 0 {
			sr.AvgHTTPSLatencyV6 = v6Sum / time.Duration(v6Cnt)
		}
		sr.ExitSummary = joinSortedKeys(exitSet)
		sr.ExitSummaryV6 = joinSortedKeys(exitV6Set)
		out = append(out, sr)
	}

	for _, p := range providers {
		seenKeys[p.Key] = true
		process(p.Key, p.Label, byKey[p.Key])
	}
	for k, group := range byKey {
		if !seenKeys[k] && len(group) > 0 {
			process(k, group[0].Provider, group)
		}
	}

	rank := categoryOrder()
	sort.Slice(out, func(i, j int) bool {
		ri, rj := rank[out[i].Category], rank[out[j].Category]
		if ri != rj {
			return ri < rj
		}
		if out[i].StabilityTotal > 0 || out[j].StabilityTotal > 0 {
			si := float64(out[i].StabilityOK) / float64(max(out[i].StabilityTotal, 1))
			sj := float64(out[j].StabilityOK) / float64(max(out[j].StabilityTotal, 1))
			if si != sj {
				return si > sj
			}
		}
		if out[i].AvgHTTPSLatency > 0 && out[j].AvgHTTPSLatency > 0 && out[i].AvgHTTPSLatency != out[j].AvgHTTPSLatency {
			return out[i].AvgHTTPSLatency < out[j].AvgHTTPSLatency
		}
		return out[i].AvgWebLatency < out[j].AvgWebLatency
	})
	return out
}

func categoryOrder() map[Category]int {
	return map[Category]int{
		CatSmartIPv4:      0,
		CatSmartDualStack: 1,
		CatSmartPartial:   2,
		CatStandard:       3,
		CatUnavailable:    4,
	}
}

func probeSingleIP(ctx context.Context, p ProviderSpec, ip string, primaryDial, directDial DialFunc, opts ScanOptions) ProbeResult {
	res := ProbeResult{
		IP:          ip,
		ProviderKey: p.Key,
		Provider:    p.Label,
	}

	ghA, ghDT, err := dnswire.Resolve(ctx, primaryDial, ip, "github.com", dnsmessage.TypeA, opts.Timeout)
	if err != nil || len(ghA) == 0 {
		if opts.CompareDirect && opts.Tunnel != nil {
			res.DirectTested = true
			if dA, dDT, derr := dnswire.Resolve(ctx, directDial, ip, "github.com", dnsmessage.TypeA, opts.Timeout); derr == nil && len(dA) > 0 {
				res.ReachableDirect = true
				res.DirectLatency = dDT
				res.WebLatency = dDT
				res.Category = CatUnavailable
				res.Tags = append(res.Tags, "UDP:53", "RU-only(direct)", "blocked-in-tunnel")
				if p.KnownNote != "" {
					res.Tags = append(res.Tags, p.KnownNote)
				}
				return res
			}
		}
		res.Category = CatUnavailable
		res.Tags = append(res.Tags, "UDP:53-timeout")
		if p.KnownNote != "" {
			res.Tags = append(res.Tags, p.KnownNote)
		}
		if err != nil {
			res.Error = err.Error()
		}
		return res
	}

	if opts.Tunnel != nil {
		res.ReachableTunnel = true
	} else {
		res.ReachableDirect = true
	}
	res.WebLatency = ghDT
	res.Tags = append(res.Tags, "UDP:53")

	if opts.CompareDirect && opts.Tunnel != nil {
		res.DirectTested = true
		if dA, dDT, derr := dnswire.Resolve(ctx, directDial, ip, "github.com", dnsmessage.TypeA, opts.Timeout); derr == nil && len(dA) > 0 {
			res.ReachableDirect = true
			res.DirectLatency = dDT
			res.Tags = append(res.Tags, "Universal-DNS")
		} else {
			res.Tags = append(res.Tags, "Tunnel-only-DNS")
		}
	}

	if p.IsStandard {
		res.Category = CatStandard
		res.Tags = append(res.Tags, "no-geo-bypass")
		return res
	}

	gemA, _, _ := dnswire.Resolve(ctx, primaryDial, ip, "gemini.google.com", dnsmessage.TypeA, opts.Timeout)
	dailyA, _, _ := dnswire.Resolve(ctx, primaryDial, ip, "daily-cloudcode-pa.googleapis.com", dnsmessage.TypeA, opts.Timeout)
	ccA, _, _ := dnswire.Resolve(ctx, primaryDial, ip, "cloudcode-pa.googleapis.com", dnsmessage.TypeA, opts.Timeout)
	gptA, _, _ := dnswire.Resolve(ctx, primaryDial, ip, "chatgpt.com", dnsmessage.TypeA, opts.Timeout)

	res.ProxiesGemini = len(gemA) > 0 && !IsDirectGoogleIP(gemA[0])
	res.ProxiesDailyAPI = len(dailyA) > 0 && !IsDirectGoogleIP(dailyA[0])
	res.CloudcodeDirect = len(ccA) > 0 && IsDirectGoogleIP(ccA[0])
	if res.ProxiesGemini {
		res.Tags = append(res.Tags, "Gemini")
	} else {
		res.Tags = append(res.Tags, "no-Gemini")
	}
	if res.ProxiesDailyAPI {
		if res.CloudcodeDirect {
			res.Tags = append(res.Tags, "AG:daily-only")
		} else {
			res.Tags = append(res.Tags, "AG:all-proxied")
		}
	} else {
		res.Tags = append(res.Tags, "no-AG")
	}

	if len(gptA) > 0 {
		if loc, colo, exitIP, ok := probeExitRegion(ctx, primaryDial, gptA[0], opts.Timeout); ok {
			res.ExitLoc = loc
			res.ExitColo = colo
			res.ExitIP = exitIP
		}
	}

	okCount, totalCount, avgDur := probeStabilityForFamily(
		ctx, primaryDial, firstIP(gemA), firstIP(dailyA), firstIP(gptA),
		res.ProxiesGemini, res.ProxiesDailyAPI, opts.Probes, opts.Timeout,
	)
	res.StabilityOK = okCount
	res.StabilityTotal = totalCount
	res.AvgHTTPSLatency = avgDur

	var okV6, totalV6 int
	if opts.ScanIPv6 {
		gemAAAA, _, _ := dnswire.Resolve(ctx, primaryDial, ip, "gemini.google.com", dnsmessage.TypeAAAA, opts.Timeout)
		dailyAAAA, _, _ := dnswire.Resolve(ctx, primaryDial, ip, "daily-cloudcode-pa.googleapis.com", dnsmessage.TypeAAAA, opts.Timeout)
		gptAAAA, _, _ := dnswire.Resolve(ctx, primaryDial, ip, "chatgpt.com", dnsmessage.TypeAAAA, opts.Timeout)
		res.HasAAAA = len(gemAAAA)+len(dailyAAAA)+len(gptAAAA) > 0
		res.ProxiesGeminiV6 = len(gemAAAA) > 0 && !IsDirectGoogleIP(gemAAAA[0])
		res.ProxiesDailyV6 = len(dailyAAAA) > 0 && !IsDirectGoogleIP(dailyAAAA[0])

		if res.ProxiesGeminiV6 {
			res.Tags = append(res.Tags, "Gemini:v6")
		}
		if res.ProxiesDailyV6 {
			res.Tags = append(res.Tags, "AG:v6")
		}
		if len(gptAAAA) > 0 {
			if loc, colo, _, ok := probeExitRegion(ctx, primaryDial, gptAAAA[0], opts.Timeout); ok {
				res.ExitLocV6 = loc
				res.ExitColoV6 = colo
				if colo != "" {
					res.Tags = append(res.Tags, "exit-v6:"+loc+"/"+colo)
				} else {
					res.Tags = append(res.Tags, "exit-v6:"+loc)
				}
			}
		}

		var avgV6 time.Duration
		okV6, totalV6, avgV6 = probeStabilityForFamily(
			ctx, primaryDial, firstIP(gemAAAA), firstIP(dailyAAAA), firstIP(gptAAAA),
			res.ProxiesGeminiV6, res.ProxiesDailyV6, opts.Probes, opts.Timeout,
		)
		res.StabilityOKV6 = okV6
		res.StabilityTotalV6 = totalV6
		res.AvgHTTPSLatencyV6 = avgV6
		if totalV6 > 0 {
			if okV6 == 0 {
				res.Tags = append(res.Tags, "HTTPS-v6-dead")
			} else {
				res.Tags = append(res.Tags, "HTTPS-v6-ok")
			}
		}
	}

	effectiveOK := okCount + okV6
	effectiveGem := res.ProxiesGemini || (opts.ScanIPv6 && res.ProxiesGeminiV6 && okV6 > 0)
	effectiveDaily := res.ProxiesDailyAPI || (opts.ScanIPv6 && res.ProxiesDailyV6 && okV6 > 0)
	onlyRUExit := res.ExitLoc == "RU" && !(opts.ScanIPv6 && res.ExitLocV6 != "" && res.ExitLocV6 != "RU")

	switch {
	case effectiveOK == 0:
		res.Category = CatUnavailable
		res.Tags = append(res.Tags, "HTTPS-dead")
	case !effectiveGem || !effectiveDaily || onlyRUExit:
		res.Category = CatSmartPartial
	case okV6 > 0 && okCount > 0:
		res.Category = CatSmartDualStack
	case res.HasAAAA || okCount == 0:
		res.Category = CatSmartPartial
	default:
		res.Category = CatSmartIPv4
	}
	return res
}

func sortResults(results []ProbeResult) {
	catRank := categoryOrder()
	sort.Slice(results, func(i, j int) bool {
		ri, rj := catRank[results[i].Category], catRank[results[j].Category]
		if ri != rj {
			return ri < rj
		}
		if results[i].StabilityTotal > 0 || results[j].StabilityTotal > 0 {
			si := float64(results[i].StabilityOK) / float64(max(results[i].StabilityTotal, 1))
			sj := float64(results[j].StabilityOK) / float64(max(results[j].StabilityTotal, 1))
			if si != sj {
				return si > sj
			}
			if results[i].AvgHTTPSLatency != results[j].AvgHTTPSLatency {
				return results[i].AvgHTTPSLatency < results[j].AvgHTTPSLatency
			}
		}
		return results[i].WebLatency < results[j].WebLatency
	})
}

func firstIP(ips []string) string {
	if len(ips) > 0 {
		return ips[0]
	}
	return ""
}

func isIPv6Addr(s string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(s))
	return err == nil && addr.Is6()
}

func joinSortedKeys(m map[string]bool) string {
	if len(m) == 0 {
		return "-"
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return strings.Join(keys, ",")
}

func probeStabilityForFamily(ctx context.Context, dial DialFunc, gemIP, dailyIP, gptIP string, hasGem, hasDaily bool, probes int, timeout time.Duration) (okCount, totalCount int, avg time.Duration) {
	var sumDur time.Duration
	if hasGem && gemIP != "" {
		ok, a := probeHTTPSSeries(ctx, dial, "https://gemini.google.com/", gemIP, http.MethodHead, "", probes, timeout)
		okCount += ok
		totalCount += probes
		sumDur += a * time.Duration(ok)
	}
	if hasDaily && dailyIP != "" {
		ok, a := probeHTTPSSeries(ctx, dial, "https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist", dailyIP, http.MethodPost, "{}", probes, timeout)
		okCount += ok
		totalCount += probes
		sumDur += a * time.Duration(ok)
	}
	if totalCount == 0 && gptIP != "" {
		ok, a := probeHTTPSSeries(ctx, dial, "https://chatgpt.com/", gptIP, http.MethodHead, "", probes, timeout)
		okCount += ok
		totalCount += probes
		sumDur += a * time.Duration(ok)
	}
	if okCount > 0 {
		avg = sumDur / time.Duration(okCount)
	}
	return okCount, totalCount, avg
}

func resolveViaResolvers(ctx context.Context, dial DialFunc, host string, timeout time.Duration, includeIPv6 bool) []string {
	seen := make(map[string]bool)
	var out []string
	add := func(ips []string) {
		for _, ip := range ips {
			if !seen[ip] {
				seen[ip] = true
				out = append(out, ip)
			}
		}
	}
	for _, resolver := range []string{"1.1.1.1", "8.8.8.8"} {
		if ips, _, err := dnswire.Resolve(ctx, dial, resolver, host, dnsmessage.TypeA, timeout); err == nil && len(ips) > 0 {
			add(ips)
			break
		}
	}
	if includeIPv6 {
		for _, resolver := range []string{"1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"} {
			if ips, _, err := dnswire.Resolve(ctx, dial, resolver, host, dnsmessage.TypeAAAA, timeout); err == nil && len(ips) > 0 {
				add(ips)
				break
			}
		}
	}
	return out
}

func hostDialer(bypassMark uint32) DialFunc {
	d := &net.Dialer{
		Control: warp.SocketControl(bypassMark, 0),
	}
	return d.DialContext
}

func probeExitRegion(ctx context.Context, dial DialFunc, pinIP string, timeout time.Duration) (loc, colo, exitIP string, ok bool) {
	status, body, _, err := doPinnedHTTPS(ctx, dial, http.MethodGet, "https://chatgpt.com/cdn-cgi/trace", pinIP, "", timeout)
	if err != nil || status != http.StatusOK {
		return "", "", "", false
	}
	for _, line := range strings.Split(body, "\n") {
		k, v, found := strings.Cut(strings.TrimSpace(line), "=")
		if !found {
			continue
		}
		switch k {
		case "loc":
			loc = v
		case "colo":
			colo = v
		case "ip":
			exitIP = v
		}
	}
	return loc, colo, exitIP, loc != ""
}

func probeHTTPSSeries(ctx context.Context, dial DialFunc, urlStr, pinIP, method, body string, count int, timeout time.Duration) (int, time.Duration) {
	okCount := 0
	var total time.Duration
	for i := 0; i < count; i++ {
		code, _, dt, err := doPinnedHTTPS(ctx, dial, method, urlStr, pinIP, body, timeout)
		if err == nil && ((code >= 200 && code < 400) || (method == http.MethodPost && code == http.StatusUnauthorized)) {
			okCount++
			total += dt
		}
	}
	if okCount == 0 {
		return 0, 0
	}
	return okCount, total / time.Duration(okCount)
}

func doPinnedHTTPS(ctx context.Context, dial DialFunc, method, urlStr, pinIP, reqBody string, timeout time.Duration) (int, string, time.Duration, error) {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var bodyReader io.Reader
	if reqBody != "" {
		bodyReader = strings.NewReader(reqBody)
	}
	req, err := http.NewRequestWithContext(reqCtx, method, urlStr, bodyReader)
	if err != nil {
		return 0, "", 0, err
	}
	if reqBody != "" {
		req.Header.Set("Content-Type", "application/json")
	}

	tr := &http.Transport{
		DisableKeepAlives: true,
		ForceAttemptHTTP2: true,
		DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			_, port, _ := net.SplitHostPort(addr)
			if port == "" {
				port = "443"
			}
			netw := "tcp4"
			if isIPv6Addr(pinIP) {
				netw = "tcp6"
			}
			return dial(dctx, netw, net.JoinHostPort(pinIP, port))
		},
	}
	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	t0 := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", 0, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, string(data), time.Since(t0), nil
}
