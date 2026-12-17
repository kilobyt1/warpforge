package dns

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"warpforge/internal/warp"
)

func makeAnswer(name string, addr byte) dnsmessage.Resource {
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name), Class: dnsmessage.ClassINET},
		Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, addr}},
	}
}

// replyDialer is entirely in memory. It echoes the actual transaction ID.
func replyDialer(t *testing.T) DialFunc {
	t.Helper()
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, s := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer s.Close()
			msg := make([]byte, 1024)
			n, err := s.Read(msg)
			if err != nil {
				return
			}
			var req dnsmessage.Message
			if err := req.Unpack(msg[:n]); err != nil {
				t.Errorf("unpack: %v", err)
				return
			}
			req.Response = true
			req.Answers = []dnsmessage.Resource{makeAnswer(req.Questions[0].Name.String(), 1)}
			response, err := req.Pack()
			if err != nil {
				t.Errorf("pack: %v", err)
				return
			}
			_, _ = s.Write(response)
		}()
		t.Cleanup(func() { c.Close(); <-done })
		return c, nil
	}
}

func TestDirectOnlyDNSNotExportedForTunnel(t *testing.T) {
	fail := func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("tunnel offline") }
	provider := ProviderSpec{Key: "standard", Label: "Standard", IsStandard: true}
	opts := ScanOptions{Tunnel: &warp.Tunnel{}, Timeout: time.Second, CompareDirect: true}
	node := probeSingleIP(t.Context(), provider, "192.0.2.2", fail, replyDialer(t), opts)
	if node.Category != CatUnavailable || !node.DirectTested || !node.ReachableDirect || node.ReachableTunnel || node.WebLatency != 0 || node.DNSOK != 0 {
		t.Fatalf("unexpected status %+v", node)
	}
	grid := AggregateByService([]ProviderSpec{provider}, []ProbeResult{node})
	if len(grid) != 1 || len(grid[0].HealthyIPs) != 0 || len(grid[0].DeadIPs) != 1 {
		t.Errorf("direct-only node was selectable: %+v", grid)
	}
	opts.CompareDirect = false
	node = probeSingleIP(t.Context(), provider, "192.0.2.2", replyDialer(t), nil, opts)
	if node.Category != CatStandard || !node.ReachableTunnel || node.ReachableDirect || node.DirectTested {
		t.Fatalf("unexpected standard status %+v", node)
	}
}

func TestDirectComparisonSeparateFromTunnel(t *testing.T) {
	provider := ProviderSpec{Key: "standard", Label: "Standard", IsStandard: true}
	opts := ScanOptions{Probes: 3, Tunnel: &warp.Tunnel{}, Timeout: time.Second, CompareDirect: true}
	for _, reachable := range []bool{false, true} {
		calls := 0
		reply := replyDialer(t)
		host := func(ctx context.Context, network, addr string) (net.Conn, error) {
			calls++
			if !reachable {
				return nil, errors.New("offline")
			}
			return reply(ctx, network, addr)
		}
		node := probeSingleIP(t.Context(), provider, "192.0.2.3", reply, host, opts)
		if !node.DirectTested || calls != 1 || node.ReachableDirect != reachable || !node.ReachableTunnel ||
			node.Category != CatStandard || node.DNSOK != 3 || node.DNSTotal != 3 {
			t.Fatalf("bad comparison: %+v", node)
		}
	}
}

func TestTunnelHostnameFailureDoesNotFallBackToHost(t *testing.T) {
	opts := ScanOptions{Tunnel: &warp.Tunnel{}, CustomProviders: []ProviderSpec{
		{Key: "one", Label: "One", Host: "dns.example.invalid"},
	}}
	failed := func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("offline") }
	hostDial := func(context.Context, string, string) (net.Conn, error) {
		t.Error("attempted an unrequested lookup outside the tunnel")
		return nil, errors.New("direct DNS disabled")
	}
	nodes, err := scanProviders(t.Context(), opts, failed, hostDial)
	if err != nil || len(nodes) != 1 || nodes[0].Category != CatUnavailable || nodes[0].Error == "" {
		t.Fatalf("unexpected lookup result %v, %v", nodes, err)
	}
}

func TestStaticIPv6ResolverUsesSelectedTransport(t *testing.T) {
	reply := replyDialer(t)
	mock := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network != "udp6" || addr != "[2001:db8::1]:53" {
			t.Errorf("unexpected dial: %s %s", network, addr)
			return nil, errors.New("unexpected dial")
		}
		return reply(ctx, network, addr)
	}
	opts := ScanOptions{Probes: 2, Tunnel: &warp.Tunnel{}, CustomProviders: []ProviderSpec{
		{Key: "v6", Label: "v6", StaticIPs: []string{"2001:db8::1", "2001:0db8::1"}, IsStandard: true},
	}}
	nodes, err := scanProviders(t.Context(), opts, mock, nil)
	if err != nil || len(nodes) != 1 || nodes[0].DNSOK != 2 || nodes[0].DirectTested {
		t.Errorf("unexpected DNS result: %+v, %v", nodes, err)
	}
}

func TestScanOfflineWithWorkingDNS(t *testing.T) {
	reply := replyDialer(t)
	mock := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if network == "udp4" {
			return reply(ctx, network, addr)
		}
		return nil, errors.New("test HTTPS failure")
	}
	opts := ScanOptions{Probes: 1, CustomProviders: []ProviderSpec{
		{Key: "one", Label: "One", StaticIPs: []string{"192.0.2.1", "192.0.2.1"}},
		{Key: "two", Label: "Two", Host: "dns.example.invalid", IsStandard: true},
	}}
	nodes, err := scanProviders(t.Context(), opts, mock, nil)
	if err != nil || len(nodes) != 2 {
		t.Fatalf("expected two distinct nodes: %+v, %v", nodes, err)
	}
	if nodes[0].Category != CatStandard || nodes[1].Category != CatUnavailable || nodes[1].StabilityTotal != 2 ||
		nodes[1].StabilityReached != 0 || nodes[1].StabilityOK != 0 || nodes[1].Error == "" {
		t.Errorf("HTTPS failure reported as a working service: %+v", nodes)
	}
}

func TestScanCancellationIsNotPartialSuccess(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	opts := ScanOptions{CustomProviders: []ProviderSpec{{Key: "one", Label: "One", StaticIPs: []string{"192.0.2.1", "192.0.2.2"}}}}
	mock := func(context.Context, string, string) (net.Conn, error) { cancel(); return nil, context.Canceled }
	nodes, err := scanProviders(ctx, opts, mock, nil)
	if !errors.Is(err, context.Canceled) || len(nodes) != 0 {
		t.Errorf("canceled scan yielded %+v, %v", nodes, err)
	}
}

func TestStandardResolverStability(t *testing.T) {
	for _, successes := range []int{0, 1, 2, 3} {
		calls := 0
		reply := replyDialer(t)
		dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
			calls++
			if calls <= 3-successes {
				return nil, errors.New("dropped packet")
			}
			return reply(ctx, network, addr)
		}
		p := ProviderSpec{Key: "standard", Label: "Standard", IsStandard: true}
		result := probeSingleIP(t.Context(), p, "192.0.2.1", dial, nil, ScanOptions{Timeout: time.Second, Probes: 3})
		if (result.Category == CatStandard) != (successes >= 2) || calls != 3 || result.DNSOK != successes || result.DNSTotal != 3 {
			t.Errorf("wrong DNS stability %+v", result)
		}
	}
}

func TestStandardPrefersReliableResolverOverFastOutlier(t *testing.T) {
	records := []ProbeResult{
		{IP: "192.0.2.1", ProviderKey: "first", Category: CatStandard, DNSOK: 2, DNSTotal: 3, WebLatency: time.Millisecond},
		{IP: "192.0.2.2", ProviderKey: "second", Category: CatStandard, DNSOK: 3, DNSTotal: 3, WebLatency: 50 * time.Millisecond},
	}
	sortResults(records)
	services := AggregateByService([]ProviderSpec{{Key: "first"}, {Key: "second"}}, records)
	if len(services) != 2 || records[0].ProviderKey != "second" || services[0].Key != "second" || services[0].DNSTotal != 3 || services[1].DNSOK != 2 {
		t.Fatal("failed to prioritize reliable replies")
	}
}
