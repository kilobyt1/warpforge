package config

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"warpforge/internal/dns"
	"warpforge/internal/dnswire"
	"warpforge/internal/warp"
)

// SmokeResult records per-target DNS and HTTPS probe metrics inside the isolated WARP tunnel.
type SmokeResult struct {
	Target      string `json:"target"`
	Resolved    string `json:"resolved"`
	Code        int    `json:"code"`
	Status      string `json:"status"`
	RTTMs       int64  `json:"rtt_ms"`
	DNSMS       int64  `json:"dns_ms"`
	DNSAttempts int    `json:"dns_attempts"`
	DNSServer   int    `json:"dns_server,omitempty"`
	ViaSmartDNS bool   `json:"via_smart_dns,omitempty"`
	Detail      string `json:"detail,omitempty"`
	Err         string `json:"err,omitempty"`
}

// HTTPStatus classifies an anonymous HTTP response code without conflating auth challenges with failures.
func HTTPStatus(code int) string {
	switch {
	case code >= 200 && code < 300:
		return "ok"
	case code >= 300 && code < 400:
		return "redirect"
	case code == 401:
		return "auth_required"
	case code == 403:
		return "blocked_or_waf"
	case code == 429:
		return "rate_limited"
	case code >= 500 && code < 600:
		return "server_error"
	default:
		return "http_error"
	}
}

type smokeTarget struct {
	label, host, url, method, body string
	isAI                           bool
	isTrace                        bool
	v6Only                         bool
}

type resolution struct {
	addresses []string
	attempts  int
	server    int
}

type lookupFunc func(context.Context, string) (resolution, error)
type askDNS func(context.Context, string, string, dnsmessage.Type, time.Duration) ([]string, error)
type probeFunc func(context.Context, string, string, string, string, time.Duration) (int, string, time.Duration, error)

var errNoAddressRecord = errors.New("no address record")

// lookupSelected queries configured profile DNS servers in order with per-server budget and zero host-DNS fallback.
func lookupSelected(ctx context.Context, servers []string, name string, ipv6 bool, ask askDNS) (resolution, error) {
	types := []dnsmessage.Type{dnsmessage.TypeA}
	if ipv6 {
		types = append(types, dnsmessage.TypeAAAA)
	}
	return lookupSelectedTypes(ctx, servers, name, types, ask)
}

func lookupSelectedTypes(ctx context.Context, servers []string, name string, types []dnsmessage.Type, ask askDNS) (resolution, error) {
	var res resolution
	if len(servers) == 0 {
		return res, errors.New("no DNS servers selected")
	}
	var lastErr error
	limit := max(2, len(servers))
	for i := 0; i < limit; i++ {
		srvIdx := i % len(servers)
		for _, qtype := range types {
			if err := ctx.Err(); err != nil {
				return res, err
			}
			res.attempts++
			budget := 1700 * time.Millisecond
			if deadline, ok := ctx.Deadline(); ok {
				budget = min(budget, time.Until(deadline)/time.Duration((limit-i)*len(types)))
			}
			queryCtx, cancel := context.WithTimeout(ctx, budget)
			ips, err := ask(queryCtx, servers[srvIdx], name, qtype, budget)
			cancel()
			if err != nil {
				if ctx.Err() != nil {
					return res, ctx.Err()
				}
				if errors.Is(err, dnswire.ErrName) {
					return res, err
				}
				lastErr = err
				break
			}
			if len(ips) > 0 {
				res.addresses = ips
				res.server = srvIdx + 1
				return res, nil
			}
			lastErr = errNoAddressRecord
		}
	}
	return res, lastErr
}

func profileLookup(dial dnswire.DialFunc, servers []string, ipv6 bool) lookupFunc {
	types := []dnsmessage.Type{dnsmessage.TypeA}
	if ipv6 {
		types = append(types, dnsmessage.TypeAAAA)
	}
	return profileLookupTypes(dial, servers, types)
}

func profileLookupTypes(dial dnswire.DialFunc, servers []string, types []dnsmessage.Type) lookupFunc {
	return func(ctx context.Context, name string) (resolution, error) {
		return lookupSelectedTypes(ctx, servers, name, types, func(qCtx context.Context, ip, host string, typ dnsmessage.Type, timeout time.Duration) ([]string, error) {
			ips, _, err := dnswire.Resolve(qCtx, dial, ip, host, typ, timeout)
			return ips, err
		})
	}
}

func checkTarget(ctx context.Context, c smokeTarget, warpLoc string, lookup lookupFunc, probe probeFunc) SmokeResult {
	dnsCtx, cancel := context.WithTimeout(ctx, 5250*time.Millisecond)
	t0 := time.Now()
	found, err := lookup(dnsCtx, c.host)
	cancel()

	sr := SmokeResult{
		Target:      c.label,
		Status:      "dns_error",
		DNSMS:       time.Since(t0).Milliseconds(),
		DNSAttempts: found.attempts,
		DNSServer:   found.server,
	}
	if err != nil {
		if c.v6Only && errors.Is(err, errNoAddressRecord) {
			sr.Status = "no_aaaa"
			sr.Detail = "No AAAA"
			return sr
		}
		sr.Err = err.Error()
		return sr
	}
	var candidates []string
	for _, raw := range found.addresses {
		ip, perr := netip.ParseAddr(raw)
		if perr != nil || !ip.IsGlobalUnicast() || ip.Zone() != "" {
			continue
		}
		if !ip.Is4In6() && (!c.v6Only || ip.Is6()) {
			candidates = append(candidates, ip.String())
		}
	}
	if len(candidates) == 0 {
		if c.v6Only {
			sr.Status = "no_aaaa"
			sr.Detail = "No AAAA"
			return sr
		}
		sr.Err = "no usable DNS answer"
		return sr
	}

	deadline := time.Now().Add(5 * time.Second)
	var code int
	var body string
	var rtt time.Duration
	var herr error
	for i, addr := range candidates {
		sr.Resolved = addr
		budget := time.Until(deadline) / time.Duration(len(candidates)-i)
		pCtx, stop := context.WithTimeout(ctx, budget)
		code, body, rtt, herr = probe(pCtx, c.method, c.url, addr, c.body, budget)
		stop()
		if herr == nil || ctx.Err() != nil {
			break
		}
	}
	if c.host == "gemini.google.com" || c.host == "daily-cloudcode-pa.googleapis.com" {
		if !dns.IsDirectGoogleIP(sr.Resolved) {
			sr.ViaSmartDNS = true
			sr.Detail = "SmartDNS"
		} else {
			sr.Detail = "Direct Google"
		}
	}

	sr.Code = code
	sr.RTTMs = rtt.Milliseconds()
	sr.Status = HTTPStatus(code)
	if herr != nil {
		sr.Status = "network_error"
		sr.Err = herr.Error()
		return sr
	}

	if c.isTrace && code == 200 {
		var loc, colo string
		for _, line := range strings.Split(body, "\n") {
			k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
			if !ok {
				continue
			}
			switch k {
			case "loc":
				loc = strings.TrimSpace(v)
			case "colo":
				colo = strings.TrimSpace(v)
			}
		}
		if loc != "" {
			if colo != "" {
				sr.Detail = loc + "/" + colo
			} else {
				sr.Detail = "loc=" + loc
			}
			if loc != "RU" && (warpLoc == "" || loc != warpLoc) {
				sr.ViaSmartDNS = true
			}
		}
	}
	return sr
}

// SmokeTargets lists the targets verified in RunSmokeTest (connectivity + AI SmartDNS bypass).
func smokeTargets() []smokeTarget {
	return []smokeTarget{
		{label: "YouTube", host: "www.youtube.com", url: "https://www.youtube.com/", method: "HEAD"},
		{label: "Telegram", host: "web.telegram.org", url: "https://web.telegram.org/", method: "HEAD"},
		{label: "Discord", host: "discord.com", url: "https://discord.com/", method: "HEAD"},
		{label: "Instagram", host: "www.instagram.com", url: "https://www.instagram.com/", method: "HEAD"},
		{label: "Gemini", host: "gemini.google.com", url: "https://gemini.google.com/", method: "HEAD", isAI: true},
		{label: "Antigravity API", host: "daily-cloudcode-pa.googleapis.com", url: "https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist", method: "POST", body: "{}", isAI: true},
		{label: "ChatGPT", host: "chatgpt.com", url: "https://chatgpt.com/cdn-cgi/trace", method: "GET", isAI: true, isTrace: true},
		{label: "Claude", host: "claude.ai", url: "https://claude.ai/", method: "HEAD", isAI: true},
	}
}

// RunSmokeTest verifies the assembled Endpoint + DNS entirely inside an in-memory netstack tunnel.
func RunSmokeTest(ctx context.Context, acct warp.Account, obf warp.Obfuscation, endpoint string, dnsIPs []string, mtu int, bypassMark uint32) (warp.TraceMeta, []SmokeResult, error) {
	return RunSmokeTestWithIPv6(ctx, acct, obf, endpoint, dnsIPs, mtu, bypassMark, false)
}

// RunSmokeTestWithIPv6 runs Smoke Test and optionally probes AAAA (IPv6) records for every target.
func RunSmokeTestWithIPv6(ctx context.Context, acct warp.Account, obf warp.Obfuscation, endpoint string, dnsIPs []string, mtu int, bypassMark uint32, scanIPv6 bool) (warp.TraceMeta, []SmokeResult, error) {
	return SmokeProfile(ctx, acct, obf, RenderOptions{Endpoint: endpoint, DNS: dnsIPs, MTU: mtu,
		Keepalive: warp.KeepaliveSec, IPv6: acct.IPv6 != ""}, bypassMark, scanIPv6)
}

func SmokeProfile(ctx context.Context, acct warp.Account, obf warp.Obfuscation, opts RenderOptions, bypassMark uint32, scanIPv6 bool) (warp.TraceMeta, []SmokeResult, error) {
	if err := opts.Validate(acct, obf); err != nil {
		return warp.TraceMeta{}, nil, err
	}
	if !opts.IPv6 {
		acct.IPv6 = ""
	}
	servers := opts.DNS
	dnsAddrs := make([]netip.Addr, len(servers))
	for i, ip := range servers {
		dnsAddrs[i] = netip.MustParseAddr(ip)
		if dnsAddrs[i].Is6() && acct.IPv6 == "" {
			return warp.TraceMeta{}, nil, fmt.Errorf("IPv6 DNS requires an IPv6 address on the WARP account")
		}
	}
	if scanIPv6 && acct.IPv6 == "" {
		return warp.TraceMeta{}, nil, fmt.Errorf("enable IPv6 in the profile to test IPv6")
	}

	started := time.Now()
	tun, err := warp.ConnectProfile(ctx, acct, obf, opts.Endpoint, bypassMark, dnsAddrs, opts.MTU, opts.AllowedIPs, opts.Keepalive)
	if err != nil {
		return warp.TraceMeta{}, nil, err
	}
	connectMS := time.Since(started).Milliseconds()
	defer tun.Close()

	meta := warp.TraceMeta{Warp: "unknown"}
	for _, raw := range strings.Split(opts.AllowedIPs, ",") {
		if netip.MustParsePrefix(strings.TrimSpace(raw)).Contains(netip.MustParseAddr("1.1.1.1")) {
			meta, _, err = tun.FetchTrace(ctx, 5*time.Second)
			if err != nil {
				return warp.TraceMeta{}, nil, fmt.Errorf("cdn-cgi/trace failed: %w", err)
			}
			if !meta.Active() {
				return meta, nil, fmt.Errorf("WARP not active: %s", meta.Warp)
			}
			break
		}
	}
	meta.ConnectMS = connectMS

	targets := smokeTargets()
	if scanIPv6 {
		baseLen := len(targets)
		for i := 0; i < baseLen; i++ {
			t6 := targets[i]
			t6.label += " [IPv6]"
			t6.v6Only = true
			targets = append(targets, t6)
		}
	}

	dial := tun.Net().DialContext
	lookup4 := profileLookup(dial, servers, opts.IPv6 && !scanIPv6)
	lookup6 := profileLookupTypes(dial, servers, []dnsmessage.Type{dnsmessage.TypeAAAA})
	results, err := checkServicesSplit(ctx, meta.Loc, targets, lookup4, lookup6, tun.ProbeHTTPS)
	return meta, results, err
}

func checkServices(ctx context.Context, warpLoc string, checks []smokeTarget, lookup lookupFunc, probe probeFunc) ([]SmokeResult, error) {
	return checkServicesSplit(ctx, warpLoc, checks, lookup, lookup, probe)
}

func checkServicesSplit(ctx context.Context, warpLoc string, checks []smokeTarget, lookup4, lookup6 lookupFunc, probe probeFunc) ([]SmokeResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	results := make([]SmokeResult, len(checks))
	var wg sync.WaitGroup
	for i, c := range checks {
		wg.Add(1)
		go func(idx int, tgt smokeTarget) {
			defer wg.Done()
			lk := lookup4
			if tgt.v6Only {
				lk = lookup6
			}
			results[idx] = checkTarget(ctx, tgt, warpLoc, lk, probe)
		}(i, c)
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return results, nil
}
