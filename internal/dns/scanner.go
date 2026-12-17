package dns

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"warpforge/internal/config"
	"warpforge/internal/dnswire"
	"warpforge/internal/warp"
)

const DefaultProvidersFile = "dns-providers.json"

// Category classifies DNS services by behavior and compatibility instead of mixing them.
type Category string

const (
	CatStandard       Category = "Standard (no geo-bypass)"
	CatSmartIPv4      Category = "SmartDNS [IPv4-clean]"
	CatSmartDualStack Category = "SmartDNS [IPv6/AAAA]"
	CatSmartPartial   Category = "SmartDNS [Partial/Special]"
	CatUnavailable    Category = "Unavailable / DoH-only"
)

var directGooglePrefixes = []string{
	"142.250.", "142.251.", "172.217.", "216.58.", "64.233.", "74.125.", "192.178.",
}

// ProbeResult captures a single DNS node's behavior, coverage, exit region, and stability.
type ProbeResult struct {
	DNSOK            int
	DNSTotal         int
	IP               string
	ProviderKey      string
	Provider         string
	Category         Category
	Tags             []string
	WebLatency       time.Duration
	ExitLoc          string
	ExitColo         string
	ExitIP           string
	HasAAAA          bool
	ProxiesGemini    bool
	ProxiesChatGPT   bool
	ProxiesClaude    bool
	ProxiesDailyAPI  bool
	CloudcodeDirect  bool
	StabilityOK      int
	StabilityReached int
	StabilityTotal   int
	AvgHTTPSLatency  time.Duration
	DirectTested     bool
	DirectLatency    time.Duration
	ReachableDirect  bool
	ReachableTunnel  bool
	Error            string
}

// ServiceResult aggregates all probed nodes for a single DNS service grid.
type ServiceResult struct {
	DNSOK            int
	DNSTotal         int
	Key              string
	Label            string
	Category         Category
	HealthyIPs       []string
	DeadIPs          []string
	Nodes            []ProbeResult
	AvgWebLatency    time.Duration
	AvgHTTPSLatency  time.Duration
	StabilityOK      int
	StabilityReached int
	StabilityTotal   int
	ExitSummary      string
	Tags             []string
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
	CustomProviders []ProviderSpec
}

// ScanProviders tests standard and SmartDNS servers and returns per-node probe results.
func ScanProviders(ctx context.Context, opts ScanOptions) ([]ProbeResult, error) {
	directDial := hostDialer(opts.DirectBypassMk)
	primaryDial := directDial
	if opts.Tunnel != nil {
		primaryDial = opts.Tunnel.Net().DialContext
	}
	return scanProviders(ctx, opts, primaryDial, directDial)
}

func scanProviders(ctx context.Context, opts ScanOptions, tunnelDial, directDial DialFunc) ([]ProbeResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if opts.Probes < 0 || opts.Probes > 10 {
		return nil, errors.New("DNS probes must be 1..10, or 0 for default")
	}
	if opts.Workers < 0 || opts.Workers > 32 {
		return nil, errors.New("DNS workers must be 1..32, or 0 for default")
	}
	if opts.Probes == 0 {
		opts.Probes = 4
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 3 * time.Second
	}
	if opts.Workers <= 0 {
		opts.Workers = 8
	}

	providers := opts.CustomProviders
	if providers == nil {
		providers = DefaultProviders
	}
	providers, err := NormalizeProviders(providers)
	if err != nil {
		return nil, err
	}

	type job struct {
		provider ProviderSpec
		ip       string
	}

	var jobs []job
	for _, p := range providers {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		ips := p.StaticIPs
		if len(ips) == 0 && p.Host != "" {
			// A failed tunnel lookup must never leak to the host resolver.
			ips = resolveViaResolvers(ctx, tunnelDial, p.Host, opts.Timeout)
		}
		if len(ips) == 0 {
			jobs = append(jobs, job{provider: p, ip: ""})
			continue
		}
		for _, ip := range ips {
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

	for w := 0; w < min(opts.Workers, len(jobs)); w++ {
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

		var webSum, httpsSum time.Duration
		var webCnt, httpsCnt int
		rank := categoryOrder()
		exitSet := make(map[string]bool)
		tagSet := make(map[string]bool)
		seenIP := make(map[string]bool)
		sr.Category = CatUnavailable

		for _, n := range group {
			// Results are best-first. Count each node only once even if two
			// provider aliases point to the same IP in a grid.
			if seenIP[n.IP] {
				continue
			}
			seenIP[n.IP] = true
			for _, t := range n.Tags {
				if !tagSet[t] {
					tagSet[t] = true
					sr.Tags = append(sr.Tags, t)
				}
			}
			if n.IP == "" || n.IP == "-" {
				continue
			}
			sr.DNSOK += n.DNSOK
			sr.DNSTotal += n.DNSTotal
			sr.StabilityOK += n.StabilityOK
			sr.StabilityReached += n.StabilityReached
			sr.StabilityTotal += n.StabilityTotal
			if n.AvgHTTPSLatency > 0 {
				weight := max(n.StabilityReached, n.StabilityOK, 1)
				httpsSum += n.AvgHTTPSLatency * time.Duration(weight)
				httpsCnt += weight
			}
			if _, valid := rank[n.Category]; !valid || n.Category == CatUnavailable {
				sr.DeadIPs = append(sr.DeadIPs, n.IP)
				continue
			}
			// All selected addresses go into the config. Do not promise the
			// properties of the best node for an inconsistent mixed grid.
			if len(sr.HealthyIPs) == 0 || rank[n.Category] > rank[sr.Category] {
				sr.Category = n.Category
			}
			sr.HealthyIPs = append(sr.HealthyIPs, n.IP)
			if n.WebLatency > 0 {
				webSum += n.WebLatency
				webCnt++
			}
			if n.ExitLoc != "" {
				ex := n.ExitLoc
				if n.ExitColo != "" {
					ex += "/" + n.ExitColo
				}
				exitSet[ex] = true
			}
		}

		if webCnt > 0 {
			sr.AvgWebLatency = webSum / time.Duration(webCnt)
		}
		if httpsCnt > 0 {
			sr.AvgHTTPSLatency = httpsSum / time.Duration(httpsCnt)
		}
		if len(exitSet) > 0 {
			var exits []string
			for ex := range exitSet {
				exits = append(exits, ex)
			}
			sort.Strings(exits)
			sr.ExitSummary = strings.Join(exits, ",")
		} else {
			sr.ExitSummary = "-"
		}
		out = append(out, sr)
	}

	for _, p := range providers {
		if seenKeys[p.Key] {
			continue
		}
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
		if ri == rank[CatStandard] {
			if d := out[i].DNSOK*out[j].DNSTotal - out[j].DNSOK*out[i].DNSTotal; d != 0 {
				return d > 0
			}
		}
		if out[i].StabilityTotal > 0 || out[j].StabilityTotal > 0 {
			si := float64(out[i].StabilityOK) / float64(max(out[i].StabilityTotal, 1))
			sj := float64(out[j].StabilityOK) / float64(max(out[j].StabilityTotal, 1))
			if si != sj {
				return si > sj
			}
		}
		if out[i].AvgHTTPSLatency != out[j].AvgHTTPSLatency {
			return faster(out[i].AvgHTTPSLatency, out[j].AvgHTTPSLatency)
		}
		if out[i].AvgWebLatency != out[j].AvgWebLatency {
			return faster(out[i].AvgWebLatency, out[j].AvgWebLatency)
		}
		return out[i].Key < out[j].Key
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

// A missing measurement (zero) must not beat a measured latency.
func faster(a, b time.Duration) bool {
	return a > 0 && (b == 0 || a < b)
}

func probeSingleIP(ctx context.Context, p ProviderSpec, ip string, primaryDial, directDial DialFunc, opts ScanOptions) ProbeResult {
	res := ProbeResult{
		IP:          ip,
		ProviderKey: p.Key,
		Provider:    p.Label,
	}

	// Standard providers do not have an HTTPS stability test. Measure the
	// requested number of DNS replies instead of declaring the node dead
	// after one dropped packet. Do not mix in any direct-route replies.
	count := 1
	if p.IsStandard {
		count = max(1, opts.Probes)
	}
	latencies := make([]time.Duration, 0, count)
	var lastErr error
	for range count {
		if ctx.Err() != nil {
			break
		}
		ips, dt, err := dnswire.Query(ctx, primaryDial, ip, "github.com", dnsmessage.TypeA, opts.Timeout)
		res.DNSTotal++
		if err != nil || len(ips) == 0 {
			lastErr = err
			continue
		}
		latencies = append(latencies, dt)
		res.DNSOK++
	}
	// A comparison is one independent OS-route timing. Never count that
	// answer toward the tunnel's median, reliability or eligibility.
	if opts.CompareDirect && opts.Tunnel != nil && ctx.Err() == nil {
		res.DirectTested = true
		answers, dt, err := dnswire.Query(ctx, directDial, ip, "github.com", dnsmessage.TypeA, opts.Timeout)
		if err == nil && len(answers) > 0 {
			res.ReachableDirect = true
			res.DirectLatency = dt
		}
	}
	if res.DNSOK == 0 {
		if res.ReachableDirect {
			res.Category = CatUnavailable
			res.Error = "DNS responded only outside the selected tunnel"
			res.Tags = append(res.Tags, "UDP:53", "direct-only", "tunnel-unavailable")
			if p.KnownNote != "" {
				res.Tags = append(res.Tags, p.KnownNote)
			}
			return res
		}
		res.Category = CatUnavailable
		res.Tags = append(res.Tags, "UDP:53-failed")
		if p.KnownNote != "" {
			res.Tags = append(res.Tags, p.KnownNote)
		}
		if lastErr != nil {
			res.Error = lastErr.Error()
		} else {
			res.Error = "no A record"
		}
		return res
	}

	if opts.Tunnel != nil {
		res.ReachableTunnel = true
	} else {
		res.ReachableDirect = true
	}
	slices.Sort(latencies)
	middle := len(latencies) / 2
	res.WebLatency = latencies[middle]
	if len(latencies)%2 == 0 {
		res.WebLatency = (res.WebLatency + latencies[middle-1]) / 2
	}
	res.Tags = append(res.Tags, "UDP:53")

	if res.DirectTested {
		if res.ReachableDirect {
			res.Tags = append(res.Tags, "Universal-DNS")
		} else {
			res.Tags = append(res.Tags, "Tunnel-only-DNS")
		}
	}

	if p.IsStandard {
		if res.DNSOK < res.DNSTotal {
			res.Tags = append(res.Tags, "DNS:partial")
			if res.DNSOK*2 < res.DNSTotal {
				res.Category = CatUnavailable
				res.Error = "fewer than half of DNS requests succeeded"
				return res
			}
		}
		res.Category = CatStandard
		res.Tags = append(res.Tags, "no-geo-bypass")
		return res
	}

	gemA, _, _ := dnswire.Query(ctx, primaryDial, ip, "gemini.google.com", dnsmessage.TypeA, opts.Timeout)
	gemAAAA, _, gemAAAAErr := dnswire.Query(ctx, primaryDial, ip, "gemini.google.com", dnsmessage.TypeAAAA, opts.Timeout)
	dailyA, _, _ := dnswire.Query(ctx, primaryDial, ip, "daily-cloudcode-pa.googleapis.com", dnsmessage.TypeA, opts.Timeout)
	dailyAAAA, _, dailyAAAAErr := dnswire.Query(ctx, primaryDial, ip, "daily-cloudcode-pa.googleapis.com", dnsmessage.TypeAAAA, opts.Timeout)
	ccA, _, _ := dnswire.Query(ctx, primaryDial, ip, "cloudcode-pa.googleapis.com", dnsmessage.TypeA, opts.Timeout)
	gptA, _, _ := dnswire.Query(ctx, primaryDial, ip, "chatgpt.com", dnsmessage.TypeA, opts.Timeout)
	cldA, _, _ := dnswire.Query(ctx, primaryDial, ip, "claude.ai", dnsmessage.TypeA, opts.Timeout)

	res.HasAAAA = len(gemAAAA) > 0 || len(dailyAAAA) > 0
	res.ProxiesGemini = len(gemA) > 0 && !isDirectGoogle(gemA[0])
	res.ProxiesDailyAPI = len(dailyA) > 0 && !isDirectGoogle(dailyA[0])
	res.CloudcodeDirect = len(ccA) > 0 && isDirectGoogle(ccA[0])
	res.ProxiesChatGPT = len(gptA) > 0
	res.ProxiesClaude = len(cldA) > 0

	if res.HasAAAA {
		res.Tags = append(res.Tags, "IPv6/AAAA")
	} else if gemAAAAErr != nil || dailyAAAAErr != nil {
		res.Tags = append(res.Tags, "AAAA:unknown")
	} else {
		res.Tags = append(res.Tags, "IPv4-only")
	}
	// Prefix matching is only a hint. It cannot establish which route the
	// resolver actually uses or which region a service assigns to it.
	if !res.ProxiesGemini {
		res.Tags = append(res.Tags, "Gemini:not-probed")
	}
	if !res.ProxiesDailyAPI {
		res.Tags = append(res.Tags, "AG:not-probed")
	}
	if res.CloudcodeDirect {
		res.Tags = append(res.Tags, "cloudcode:Google-prefix")
	}

	if len(gptA) > 0 {
		if loc, colo, exitIP, ok := probeExitRegion(ctx, primaryDial, gptA[0], opts.Timeout); ok {
			res.ExitLoc = loc
			res.ExitColo = colo
			res.ExitIP = exitIP
		}
	}

	series := httpsSeries{result: &res, unexpected: !res.HasAAAA && (gemAAAAErr != nil || dailyAAAAErr != nil)}
	if res.ProxiesGemini {
		series.run(ctx, primaryDial, "Gemini", "https://gemini.google.com/", gemA[0], http.MethodHead, "", opts)
	}
	if res.ProxiesDailyAPI {
		series.run(ctx, primaryDial, "AG", "https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist", dailyA[0], http.MethodPost, "{}", opts)
	}
	if res.StabilityTotal == 0 && len(gptA) > 0 {
		series.run(ctx, primaryDial, "ChatGPT", "https://chatgpt.com/", gptA[0], http.MethodHead, "", opts)
	}
	series.finish()
	return res
}

func sortResults(results []ProbeResult) {
	catRank := categoryOrder()
	sort.Slice(results, func(i, j int) bool {
		ri, rj := catRank[results[i].Category], catRank[results[j].Category]
		if ri != rj {
			return ri < rj
		}
		if ri == catRank[CatStandard] {
			if d := results[i].DNSOK*results[j].DNSTotal - results[j].DNSOK*results[i].DNSTotal; d != 0 {
				return d > 0
			}
		}
		if results[i].StabilityTotal > 0 || results[j].StabilityTotal > 0 {
			si := float64(results[i].StabilityOK) / float64(max(results[i].StabilityTotal, 1))
			sj := float64(results[j].StabilityOK) / float64(max(results[j].StabilityTotal, 1))
			if si != sj {
				return si > sj
			}
		}
		if results[i].AvgHTTPSLatency != results[j].AvgHTTPSLatency {
			return faster(results[i].AvgHTTPSLatency, results[j].AvgHTTPSLatency)
		}
		if results[i].WebLatency != results[j].WebLatency {
			return faster(results[i].WebLatency, results[j].WebLatency)
		}
		if results[i].ProviderKey != results[j].ProviderKey {
			return results[i].ProviderKey < results[j].ProviderKey
		}
		return results[i].IP < results[j].IP
	})
}

func isDirectGoogle(ip string) bool {
	for _, p := range directGooglePrefixes {
		if strings.HasPrefix(ip, p) {
			return true
		}
	}
	return false
}

func resolveViaResolvers(ctx context.Context, dial DialFunc, host string, timeout time.Duration) []string {
	for _, resolver := range []string{"1.1.1.1", "8.8.8.8"} {
		ips, _, err := dnswire.Query(ctx, dial, resolver, host, dnsmessage.TypeA, timeout)
		if err == nil && len(ips) > 0 {
			return ips
		}
	}
	return nil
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

type httpsSeries struct {
	result       *ProbeResult
	totalLatency time.Duration
	unexpected   bool
}

func (s *httpsSeries) run(ctx context.Context, dial DialFunc, label, urlStr, pinIP, method, body string, opts ScanOptions) {
	for i := 0; i < opts.Probes && ctx.Err() == nil; i++ {
		code, _, dt, err := doPinnedHTTPS(ctx, dial, method, urlStr, pinIP, body, opts.Timeout)
		s.record(label, code, dt, err)
	}
}

func (s *httpsSeries) record(label string, code int, dt time.Duration, err error) {
	r := s.result
	r.StabilityTotal++
	tag := label + ":network_error"
	if err != nil {
		s.unexpected = true
		if r.Error == "" {
			r.Error = err.Error()
		}
	} else {
		r.StabilityReached++
		s.totalLatency += dt
		status := config.HTTPStatus(code)
		tag = fmt.Sprintf("%s:%s(%d)", label, status, code)
		switch {
		case status == "ok":
			r.StabilityOK++
		case label == "AG" && code == http.StatusUnauthorized:
			// A normal anonymous challenge proves transport only. If Gemini
			// returned a 2xx, this by itself doesn't make DNS unreliable.
		default:
			s.unexpected = true
		}
	}
	if !slices.Contains(r.Tags, tag) {
		r.Tags = append(r.Tags, tag)
	}
}

func (s *httpsSeries) finish() {
	r := s.result
	if r.StabilityReached > 0 {
		r.AvgHTTPSLatency = s.totalLatency / time.Duration(r.StabilityReached)
	}
	switch {
	case r.StabilityOK == 0:
		r.Category = CatUnavailable
		switch {
		case r.StabilityTotal == 0:
			r.Tags = append(r.Tags, "HTTPS:no-target")
		case r.StabilityReached == 0:
			r.Tags = append(r.Tags, "HTTPS:unreachable")
		default:
			r.Tags = append(r.Tags, "HTTPS:no-2xx")
		}
	case s.unexpected || !r.ProxiesGemini || !r.ProxiesDailyAPI || r.ExitLoc == "RU":
		r.Category = CatSmartPartial
	case r.HasAAAA:
		r.Category = CatSmartDualStack
	default:
		r.Category = CatSmartIPv4
	}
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
			return dial(dctx, "tcp4", net.JoinHostPort(pinIP, port))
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
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, string(data), time.Since(t0), err
}
