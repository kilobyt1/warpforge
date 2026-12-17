package config

import (
	"context"
	"errors"
	"fmt"
	"golang.org/x/net/dns/dnsmessage"
	"net/netip"
	"sync"
	"time"
	"warpforge/internal/dnswire"
	"warpforge/internal/warp"
)

// SmokeResult records a single target check inside the isolated netstack tunnel.
type SmokeResult struct {
	Target      string `json:"target"`
	Resolved    string `json:"resolved"`
	Code        int    `json:"code"`
	Status      string `json:"status"`
	RTTMs       int64  `json:"rtt_ms"`
	DNSMS       int64  `json:"dns_ms"`
	DNSAttempts int    `json:"dns_attempts"`
	DNSServer   int    `json:"dns_server,omitempty"`
	Err         string `json:"err,omitempty"`
}

// HTTPStatus describes an anonymous HTTP probe. Even a 2xx response does not
// establish whether an authenticated account can use the service.
func HTTPStatus(code int) string {
	switch {
	case code >= 200 && code < 300:
		return "ok"
	case code >= 300 && code < 400:
		return "redirect"
	case code == 401:
		return "auth_required"
	case code == 403:
		return "forbidden"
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
}

type resolution struct {
	addresses []string
	attempts  int
	server    int // 1-based position in the normalized list, no private IP in reports
}
type lookupFunc func(context.Context, string) (resolution, error)
type askDNS func(context.Context, string, string, dnsmessage.Type, time.Duration) ([]string, error)

// Each server has its own budget. A lost packet to the primary must not
// consume the whole deadline. Never fall back to a host resolver or a DNS
// address outside the selected profile, even on a timeout.
func lookupSelected(ctx context.Context, servers []string, name string, ipv6 bool, ask askDNS) (resolution, error) {
	var result resolution
	if len(servers) == 0 {
		return result, errors.New("no DNS servers selected")
	}
	types := []dnsmessage.Type{dnsmessage.TypeA}
	if ipv6 {
		types = append(types, dnsmessage.TypeAAAA)
	}
	var lastErr error
	// Use up to three distinct servers, or retry a lone DNS once.
	limit := min(3, max(2, len(servers)))
	for i := 0; i < limit; i++ {
		server := i % len(servers)
		for _, qtype := range types {
			if err := ctx.Err(); err != nil {
				return result, err
			}
			result.attempts++
			ips, err := ask(ctx, servers[server], name, qtype, 1700*time.Millisecond)
			if err != nil {
				if ctx.Err() != nil {
					return result, ctx.Err()
				}
				if errors.Is(err, dnswire.ErrName) {
					return result, err
				}
				lastErr = err
				break
			}
			if len(ips) > 0 {
				result.addresses = ips
				result.server = server + 1
				return result, nil
			}
			lastErr = errors.New("no address record for the selected IP family")
		}
	}
	return result, lastErr
}

func profileLookup(dial dnswire.DialFunc, servers []string, ipv6 bool) lookupFunc {
	return func(ctx context.Context, name string) (resolution, error) {
		return lookupSelected(ctx, servers, name, ipv6, func(ctx context.Context, ip, host string, typ dnsmessage.Type, timeout time.Duration) ([]string, error) {
			return dnswire.Resolve(ctx, dial, ip, host, typ, timeout)
		})
	}
}

type probeFunc func(context.Context, string, string, string, string, time.Duration) (int, string, time.Duration, error)

func checkTarget(ctx context.Context, c smokeTarget, lookup lookupFunc, probe probeFunc) SmokeResult {
	dnsCtx, cancel := context.WithTimeout(ctx, 5250*time.Millisecond)
	started := time.Now()
	found, err := lookup(dnsCtx, c.host)
	cancel()
	result := SmokeResult{Target: c.label, Status: "dns_error", DNSMS: time.Since(started).Milliseconds(), DNSAttempts: found.attempts, DNSServer: found.server}
	if err != nil {
		result.Err = err.Error()
		return result
	}
	for _, raw := range found.addresses {
		ip, err := netip.ParseAddr(raw)
		if err != nil || !ip.IsGlobalUnicast() || ip.Zone() != "" {
			continue
		}
		if ip.Unmap().Is4() {
			result.Resolved = ip.Unmap().String()
			break
		}
		if result.Resolved == "" {
			result.Resolved = ip.String()
		}
	}
	if result.Resolved == "" {
		result.Err = "no usable DNS answer"
		return result
	}
	probeCtx, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	code, _, rtt, err := probe(probeCtx, c.method, c.url, result.Resolved, c.body, 5*time.Second)
	result.Code = code
	result.RTTMs = rtt.Milliseconds()
	result.Status = HTTPStatus(code)
	if err != nil {
		result.Status = "network_error"
		result.Err = err.Error()
	}
	return result
}

// RunSmokeTest verifies the assembled Endpoint + DNS entirely inside an in-memory netstack tunnel.
func RunSmokeTest(ctx context.Context, acct warp.Account, obf warp.Obfuscation, endpoint string, dnsIPs []string, mtu int, bypassMark uint32) (warp.TraceMeta, []SmokeResult, error) {
	servers, err := NormalizeDNS(dnsIPs)
	if err != nil {
		return warp.TraceMeta{}, nil, err
	}
	dnsAddrs := make([]netip.Addr, len(servers))
	for i, ip := range servers {
		dnsAddrs[i] = netip.MustParseAddr(ip) // guaranteed by NormalizeDNS
		if dnsAddrs[i].Is6() && acct.IPv6 == "" {
			return warp.TraceMeta{}, nil, fmt.Errorf("IPv6 DNS requires an IPv6 address on the WARP account")
		}
	}

	started := time.Now()
	tun, err := warp.ConnectTunnel(ctx, acct, obf, endpoint, bypassMark, dnsAddrs, mtu)
	if err != nil {
		return warp.TraceMeta{}, nil, err
	}
	connectMS := time.Since(started).Milliseconds()
	defer tun.Close()

	meta, _, err := tun.FetchTrace(ctx, 5*time.Second)
	if err != nil {
		return warp.TraceMeta{}, nil, fmt.Errorf("cdn-cgi/trace failed: %w", err)
	}

	meta.ConnectMS = connectMS
	checks := []smokeTarget{
		{"YouTube", "www.youtube.com", "https://www.youtube.com/", "HEAD", ""},
		{"Telegram", "web.telegram.org", "https://web.telegram.org/", "HEAD", ""},
		{"Gemini", "gemini.google.com", "https://gemini.google.com/", "HEAD", ""},
		{"Antigravity API", "daily-cloudcode-pa.googleapis.com", "https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist", "POST", "{}"},
	}

	results, err := checkServices(ctx, checks, profileLookup(tun.Net().DialContext, servers, acct.IPv6 != ""), tun.ProbeHTTPS)
	return meta, results, err
}

// Exactly one HTTPS request per named service, never a generation. Slow DNS
// for one service does not stall the other services or change display order.
func checkServices(ctx context.Context, checks []smokeTarget, lookup lookupFunc, probe probeFunc) ([]SmokeResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	results := make([]SmokeResult, len(checks))
	var wg sync.WaitGroup
	for i, c := range checks {
		wg.Go(func() {
			results[i] = checkTarget(ctx, c, lookup, probe)
		})
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return results, nil
}
