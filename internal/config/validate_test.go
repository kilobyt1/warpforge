package config

import (
	"context"
	"encoding/base64"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"warpforge/internal/warp"
)

func TestNormalizeDNS(t *testing.T) {
	input := []string{" 192.0.2.1 ", "::ffff:192.0.2.1", "2001:0db8::2", "2001:db8::2"}
	got, err := NormalizeDNS(input)
	if err != nil || !reflect.DeepEqual(got, []string{"192.0.2.1", "2001:db8::2"}) {
		t.Fatalf("unexpected normalized servers %v, %v", got, err)
	}
	for _, values := range [][]string{nil, {}, {""}, {"0.0.0.0"}, {"::"}, {"127.0.0.1"}, {"ff02::1"}, {"fe80::2%zone"}, {"192.0.2.1", "bad"}} {
		if _, err := NormalizeDNS(values); err == nil {
			t.Errorf("accepted invalid DNS %q", values)
		}
	}
}

func TestPresetAndFinalValidation(t *testing.T) {
	if err := ValidatePreset(RenderOptions{}); err != nil {
		t.Errorf("must allow deferred selection: %v", err)
	}
	for _, v := range []RenderOptions{
		{Endpoint: "192.0.2.1:0"}, {Endpoint: "192.0.2.1:443\nPrivateKey = x"},
		{MTU: 575}, {MTU: 1501}, {MTU: 1279, IPv6: true}, {Keepalive: -2}, {Keepalive: 65536},
		{AllowedIPs: "192.0.2.7/24"}, {AllowedIPs: "::/0"}, {AllowedIPs: "0.0.0.0/0,"},
		{AllowedIPs: "0.0.0.0/0\n[Peer]"}, {DNS: []string{"2001:db8::2"}},
	} {
		if err := ValidatePreset(v); err == nil {
			t.Errorf("invalid preset was accepted: %v", v)
		}
	}
	for _, v := range []RenderOptions{
		{}, {Endpoint: "192.0.2.1:443"}, {DNS: []string{"192.0.2.2"}},
	} {
		if err := ValidateOptions(v); err == nil {
			t.Errorf("incomplete final profile accepted: %v", v)
		}
	}
}

func TestIPv6PeerOnlyForExternalClient(t *testing.T) {
	opts := RenderOptions{Endpoint: "[2001:db8::2]:443", DNS: []string{"192.0.2.1"}}
	if ValidateRenderEndpoint(opts.Endpoint) != nil || ValidateOptions(opts) == nil || ValidatePreset(opts) == nil {
		t.Fatal("external client and UDP4 tunnel must validate peers separately")
	}
	for _, s := range []string{"[::]:443", "[::1]:80", "[::ffff:192.0.2.1]:443", "[2001:db8::2%test]:443", "[2001:db8::2]:0", "2001:db8::2:443"} {
		if err := ValidateRenderEndpoint(s); err == nil {
			t.Errorf("accepted %s", s)
		}
	}
}

func TestRenderValidated(t *testing.T) {
	key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", 32)))
	acct := warp.Account{PrivateKey: key, PeerPublicKey: key, IPv4: "192.0.2.1/32", IPv6: "2001:db8::1/128"}
	obf, err := warp.PresetObfuscation(warp.VersionAWG20, "none")
	if err != nil {
		t.Fatal(err)
	}
	obf.H1, obf.H2, obf.H3, obf.H4 = 0, 0, 0, 0
	opts := RenderOptions{
		Endpoint: "192.0.2.2:443", DNS: []string{"192.0.2.3", "192.0.2.3", "2001:db8::2"},
		AllowedIPs: "0.0.0.0/0, ::/0,0.0.0.0/0", IPv6: true, Keepalive: -1,
	}
	got, err := RenderValidated(acct, obf, opts)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "H1 = 1\nH2 = 2\nH3 = 3\nH4 = 4\n") {
		t.Error("empty headers did not use the same defaults as the tunnel")
	}
	for _, want := range []string{"Address = 192.0.2.1/32, 2001:db8::1/128\n", "DNS = 192.0.2.3, 2001:db8::2\n", "AllowedIPs = 0.0.0.0/0, ::/0\n", "PersistentKeepalive = 25\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q", want)
		}
	}
	obf.I1 = "input\nPostUp = invalid"
	if text, err := RenderValidated(acct, obf, opts); err == nil || text != "" {
		t.Error("accepted a multiline value")
	}
	obf.I1 = ""
	acct.IPv6 = ""
	if text, err := RenderValidated(acct, obf, opts); err == nil || text != "" {
		t.Error("accepted missing IPv6 address")
	}
}

func TestSmokeTargetStates(t *testing.T) {
	target := smokeTarget{label: "example", host: "example.invalid", url: "https://example.invalid/", method: "POST", body: "{}"}
	lookup := func(context.Context, string) (resolution, error) {
		return resolution{addresses: []string{"2001:db8::1", "192.0.2.1"}}, nil
	}
	for _, tt := range []struct {
		code int
		err  error
		want string
	}{
		{200, nil, "ok"}, {204, nil, "ok"}, {302, nil, "redirect"}, {400, nil, "http_error"},
		{401, nil, "auth_required"}, {403, nil, "forbidden"}, {429, nil, "rate_limited"},
		{503, nil, "server_error"}, {0, context.DeadlineExceeded, "network_error"},
		{200, errors.New("response truncated"), "network_error"},
	} {
		probe := func(ctx context.Context, method, url, pin, body string, timeout time.Duration) (int, string, time.Duration, error) {
			if pin != "192.0.2.1" || body != target.body || url != target.url || method != target.method {
				t.Errorf("unexpected request %s %s %s %s", method, url, pin, body)
			}
			return tt.code, "omitted body", 42 * time.Millisecond, tt.err
		}
		got := checkTarget(t.Context(), target, lookup, probe)
		if got.Status != tt.want || got.Code != tt.code || got.RTTMs != 42 || got.Resolved != "192.0.2.1" || (got.Err != "") != (tt.err != nil) {
			t.Errorf("HTTP %d: got %+v, want %s", tt.code, got, tt.want)
		}
	}
	for _, ips := range [][]string{nil, {"not-an-ip"}, {"127.0.0.1"}} {
		check := checkTarget(t.Context(), target, func(context.Context, string) (resolution, error) { return resolution{addresses: ips}, nil }, nil)
		if check.Status != "dns_error" || check.Err == "" || check.Code != 0 {
			t.Errorf("unexpected DNS result %+v", check)
		}
	}
}

func TestSmokeRejectsInvalidDNSBeforeTunnel(t *testing.T) {
	for _, list := range [][]string{nil, {"bad"}, {"192.0.2.1", "bad"}, {"2001:db8::1"}} {
		_, _, err := RunSmokeTest(t.Context(), warp.Account{}, warp.Obfuscation{}, "", list, 0, 0)
		if err == nil || !strings.Contains(err.Error(), "DNS") {
			t.Errorf("expected DNS validation error, got %v", err)
		}
	}
}
