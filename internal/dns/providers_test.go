package dns

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"
)

func TestCatalogNormalization(t *testing.T) {
	one := ProviderSpec{Key: "One", Label: "Service One", StaticIPs: []string{" 192.0.2.1 ", "192.0.2.1"}}
	two := ProviderSpec{Key: "Two", Label: "Service Two", Host: " DNS.EXAMPLE.INVALID. "}
	got, err := NormalizeProviders([]ProviderSpec{one, two})
	if err != nil || len(got) != 2 || !reflect.DeepEqual(got[0].StaticIPs, []string{"192.0.2.1"}) || got[1].Host != "dns.example.invalid" {
		t.Fatalf("normalized %v %v", got, err)
	}
	if one.StaticIPs[0] != " 192.0.2.1 " {
		t.Error("mutated caller-owned addresses")
	}
	if _, ok := FindProviderIn(got, "service"); ok {
		t.Error("ambiguous service selected")
	}
	if p, ok := FindProviderIn(got, "two"); !ok || p.Key != "Two" {
		t.Error("exact lookup failed")
	}
	dup := one
	dup.Key = "one"
	for _, list := range [][]ProviderSpec{
		nil, {one, dup}, {{Key: "abc", Label: "Empty"}}, {{Key: "all", Label: "all", Host: "example.invalid"}},
		{{Key: "bad", Label: "ok", Host: "https://dns.invalid"}}, {{Key: "bad", Label: "abc\nx", Host: "example.invalid"}},
		{{Key: "bad", Label: "ok", StaticIPs: []string{"not-an-ip"}}},
		{{Key: "bad", Label: "ok", Host: "999.0.0.1"}},
	} {
		if _, err := NormalizeProviders(list); err == nil {
			t.Errorf("accepted invalid catalog %v", list)
		}
	}
}

func TestCatalogFileErrors(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "providers.json")
	if _, err := LoadProvidersChecked(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing explicit catalog: %v", err)
	}
	if err := os.WriteFile(path, []byte("broken JSON"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadProvidersChecked(path); err == nil {
		t.Error("ignored broken catalog")
	}
	if err := SaveProviders(path, nil); err == nil {
		t.Error("allowed empty catalog")
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "broken JSON" {
		t.Errorf("original catalog changed: %v", err)
	}
	if err := SaveProviders(path, DefaultProviders); err != nil {
		t.Fatal(err)
	}
	list, err := LoadProvidersChecked(path)
	if err != nil || !reflect.DeepEqual(list, DefaultProviders) {
		t.Errorf("catalog round trip failed: %v", err)
	}
}

func TestScanInvalidInputs(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := ScanProviders(ctx, ScanOptions{}); !errors.Is(err, context.Canceled) {
		t.Error("ignored cancellation")
	}
	for _, opts := range []ScanOptions{{Probes: 11}, {Workers: 33}, {CustomProviders: []ProviderSpec{}}} {
		if _, err := ScanProviders(t.Context(), opts); err == nil {
			t.Error("expected invalid options")
		}
	}
}

func TestHTTPSDiagnostics(t *testing.T) {
	for _, test := range []struct {
		label string
		code  int
		err   error
		want  CatResult
	}{
		{"AG", 401, nil, CatResult{0, 1, CatUnavailable, "AG:auth_required(401)"}},
		{"AG", 403, nil, CatResult{0, 1, CatUnavailable, "AG:forbidden(403)"}},
		{"AG", 429, nil, CatResult{0, 1, CatUnavailable, "AG:rate_limited(429)"}},
		{"AG", 503, nil, CatResult{0, 1, CatUnavailable, "AG:server_error(503)"}},
		{"Gemini", 302, nil, CatResult{0, 1, CatUnavailable, "Gemini:redirect(302)"}},
		{"AG", 0, context.DeadlineExceeded, CatResult{0, 0, CatUnavailable, "AG:network_error"}},
		{"Gemini", 204, nil, CatResult{1, 1, CatSmartPartial, "Gemini:ok(204)"}},
	} {
		r := ProbeResult{}
		s := httpsSeries{result: &r}
		s.record(test.label, test.code, time.Second, test.err)
		s.finish()
		w := test.want
		if r.StabilityOK != w.ok || r.StabilityReached != w.reached || r.StabilityTotal != 1 || r.Category != w.cat || !slices.Contains(r.Tags, w.tag) {
			t.Errorf("HTTP %d: unexpected result %+v", test.code, r)
		}
	}
}

type CatResult struct {
	ok, reached int
	cat         Category
	tag         string
}

func TestGridKeepsAuthChallengeSeparate(t *testing.T) {
	r := ProbeResult{IP: "192.0.2.2", ProviderKey: "example", ProxiesDailyAPI: true, ProxiesGemini: true}
	s := httpsSeries{result: &r}
	s.record("Gemini", 200, time.Millisecond, nil)
	s.record("AG", 401, 3*time.Millisecond, nil)
	s.finish()
	if r.Category != CatSmartIPv4 || r.StabilityOK != 1 || r.StabilityReached != 2 || r.AvgHTTPSLatency != 2*time.Millisecond {
		t.Fatalf("unexpected anonymous probe: %+v", r)
	}
	mixed := r
	mixed.IP = "192.0.2.3"
	mixed.Category = CatSmartPartial
	bad := ProbeResult{IP: "192.0.2.4", ProviderKey: "example", Category: CatUnavailable, StabilityReached: 1, StabilityTotal: 2, AvgHTTPSLatency: 12 * time.Millisecond}
	grid := AggregateByService(nil, []ProbeResult{mixed, r, r, bad})[0]
	if grid.Category != CatSmartPartial || len(grid.HealthyIPs) != 2 || grid.StabilityOK != 2 || grid.StabilityReached != 5 || grid.StabilityTotal != 6 || grid.AvgHTTPSLatency != 4*time.Millisecond {
		t.Errorf("mixed service summary: %+v", grid)
	}
}
