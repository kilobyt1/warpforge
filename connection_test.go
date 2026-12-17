package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
	"warpforge/internal/config"
	"warpforge/internal/dns"
	"warpforge/internal/warp"
)

func TestDNSReportDistinguishesFailedAndOmittedComparison(t *testing.T) {
	one := dns.ProbeResult{IP: "192.0.2.1", DNSOK: 2, DNSTotal: 3, WebLatency: 17 * time.Millisecond, DirectTested: true, DirectLatency: 31 * time.Millisecond, ReachableDirect: true, ExitIP: "192.0.2.10", Error: "private message"}
	two := dns.ProbeResult{IP: "192.0.2.2", DNSTotal: 3, DirectTested: true}
	three := dns.ProbeResult{IP: "192.0.2.3", DNSOK: 3, DNSTotal: 3, ReachableDirect: true}
	result := dnsNodeResults([]dns.ProbeResult{one, one, two, three, {IP: "-"}})
	if len(result) != 3 || result[0].MedianMS != 17 || result[0].DirectMS != 31 || result[0].DirectOK == nil || !*result[0].DirectOK ||
		result[1].DirectOK == nil || *result[1].DirectOK || result[2].DirectOK != nil {
		t.Fatal("compared, failed, unrequested and duplicate DNS results conflated")
	}
	encoded, err := json.Marshal(result)
	if err != nil || bytes.Contains(encoded, []byte("private")) || bytes.Contains(encoded, []byte(one.ExitIP)) ||
		!bytes.Contains(encoded, []byte(`"direct_ok":false`)) || bytes.Count(encoded, []byte(`"direct_ok"`)) != 2 {
		t.Fatal("unexpected DNS report fields")
	}
	if text := dnsComparison(one); !strings.Contains(text, "2/3") || !strings.Contains(text, "31 ms") || !strings.Contains(text, "17 ms") || dnsComparison(three) != "" {
		t.Fatal("bad command line DNS comparison")
	}
}

func TestSingleEndpointChoice(t *testing.T) {
	for _, value := range []string{"::1", "192.0.2.1", "127.0.0.1", "162.159.192.255", "162.159.192.0", "10.0.0.1", "::ffff:162.159.192.100"} {
		if _, err := consumerEndpoint([]netip.Addr{netip.MustParseAddr(value)}); err == nil {
			t.Errorf("unexpected endpoint %s", value)
		}
	}
	got, err := consumerEndpoint([]netip.Addr{netip.MustParseAddr("192.0.2.14"), netip.MustParseAddr("162.159.192.42"), netip.MustParseAddr("162.159.192.43")})
	if err != nil || got != "162.159.192.42:2408" {
		t.Fatalf("unexpected default %q %v", got, err)
	}
}

func TestIndependentRouteAndPrivacy(t *testing.T) {
	count := 0
	lookup := func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		if network != "ip4" || host != "engage.cloudflareclient.com" {
			t.Fatal("unexpected service")
		}
		count++
		return []netip.Addr{netip.MustParseAddr("162.159.192.42")}, nil
	}
	trace := func(ctx context.Context) (warp.TraceMeta, error) {
		return warp.TraceMeta{ExitIP: "192.0.2.4", Loc: "ZZ", Colo: "ABC", Warp: "off", TraceMS: 50}, nil
	}
	route, err := inspectRoute(t.Context(), false, lookup, trace)
	if err != nil || count != 0 || route.Endpoint != "" || !route.Available || route.Warp != "off" {
		t.Fatalf("unexpected route %v %v", route, err)
	}
	data, _ := json.Marshal(route)
	var buf bytes.Buffer
	if err := printRoute(&buf, route); err != nil || strings.Contains(string(data)+buf.String(), "192.0.2.4") {
		t.Fatal("leaked exit IP")
	}
	unavailable := func(context.Context) (warp.TraceMeta, error) { return warp.TraceMeta{}, errors.New("bad trace") }
	other, err := inspectRoute(t.Context(), true, lookup, unavailable)
	if err != nil || count != 1 || other.Endpoint == "" || other.Available || other.Warp != "" || printRoute(&buf, other) == nil {
		t.Fatal("wrong fallback for missing baseline")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err = inspectRoute(ctx, true, nil, nil); !errors.Is(err, context.Canceled) {
		t.Error("cancellation ignored")
	}
}

func TestCheckModesNeverExportOrSilentlyScan(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, args := range [][]string{
		{"--check-warp", "--scan"}, {"--check-warp", "--fresh"}, {"--check-warp", "--out", "profile.conf"},
		{"--check-warp", "--check-network"}, {"--check-warp", "--dry-run"}, {"--check-warp", "--dns", ""},
		{"--check-warp", "--dns-service", "all"}, {"--check-warp", "--rotate"}, {"--check-network", "--account", "other"},
		{"--check-warp", "--endpoint", "bad"}, {"--check-warp", "--version", "unsupported"},
	} {
		if err := runCLI(t.Context(), args, strings.NewReader("")); err == nil {
			t.Errorf("accepted %v", args)
		}
	}
	if files, err := os.ReadDir("."); err != nil || len(files) != 0 {
		t.Fatal("unexpected files")
	}
}

func TestReportRequiresActiveWarp(t *testing.T) {
	for _, tc := range []struct {
		state string
		code  int
		pass  bool
	}{
		{"off", 200, false}, {"unknown", 200, false}, {"", 200, false}, {"on", 200, true}, {"plus", 401, true}, {"on", 403, false},
	} {
		meta := warp.TraceMeta{Warp: tc.state, ExitIP: "192.0.2.42", Loc: "ZZ", Colo: "ABC"}
		checks := []config.SmokeResult{{Target: "Antigravity API", Code: tc.code, Status: config.HTTPStatus(tc.code), Resolved: "192.0.2.1", DNSServer: 2}}
		var out bytes.Buffer
		err := printConnection(&out, "2.0", meta, checks)
		if (err == nil) != tc.pass || strings.Contains(out.String(), "192.0.2.") || !strings.Contains(out.String(), "#2") {
			t.Errorf("state %q code %d, err=%v", tc.state, tc.code, err)
		}
	}
}
