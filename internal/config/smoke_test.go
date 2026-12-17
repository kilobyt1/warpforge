package config

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestHTTPStatusClassification(t *testing.T) {
	cases := map[int]string{
		200: "ok",
		301: "redirect",
		401: "auth_required",
		403: "blocked_or_waf",
		429: "rate_limited",
		503: "server_error",
	}
	for code, want := range cases {
		if got := HTTPStatus(code); got != want {
			t.Fatalf("HTTPStatus(%d) = %q, want %q", code, got, want)
		}
	}
}

func TestFourthResolverAndSecondAddress(t *testing.T) {
	lookup := func(ctx context.Context, name string) (resolution, error) {
		return lookupSelected(ctx, []string{"a", "b", "c", "d"}, name, false,
			func(_ context.Context, server, _ string, _ dnsmessage.Type, _ time.Duration) ([]string, error) {
				if server != "d" {
					return nil, errors.New("offline")
				}
				return []string{"192.0.2.1", "192.0.2.2"}, nil
			})
	}
	probe := func(_ context.Context, _, _, ip, _ string, _ time.Duration) (int, string, time.Duration, error) {
		if ip == "192.0.2.1" {
			return 0, "", 0, errors.New("network error")
		}
		return 200, "", time.Millisecond, nil
	}
	got := checkTarget(context.Background(), smokeTargets()[0], "", lookup, probe)
	if got.DNSServer != 4 || got.Resolved != "192.0.2.2" || got.Status != "ok" {
		t.Fatalf("fallback failed: %+v", got)
	}
}

func TestLookupSelectedFallsBackToNextDNSServer(t *testing.T) {
	var tried []string
	res, err := lookupSelected(context.Background(), []string{"5.175.161.3", "37.221.93.141"}, "gemini.google.com", false, func(_ context.Context, server, host string, _ dnsmessage.Type, _ time.Duration) ([]string, error) {
		tried = append(tried, server)
		if server == "5.175.161.3" {
			return nil, errors.New("timeout")
		}
		return []string{"31.25.239.132"}, nil
	})
	if err != nil {
		t.Fatalf("expected fallback to succeed, got %v", err)
	}
	if len(tried) != 2 || res.server != 2 || res.attempts != 2 || res.addresses[0] != "31.25.239.132" {
		t.Fatalf("unexpected resolution: %+v tried=%v", res, tried)
	}
}

func TestCheckTargetMarksSmartDNSAndStatuses(t *testing.T) {
	lookup := func(_ context.Context, host string) (resolution, error) {
		switch host {
		case "gemini.google.com":
			return resolution{addresses: []string{"31.25.239.132"}, attempts: 1, server: 1}, nil
		case "daily-cloudcode-pa.googleapis.com":
			return resolution{addresses: []string{"142.250.74.10"}, attempts: 1, server: 1}, nil
		case "chatgpt.com":
			return resolution{addresses: []string{"104.18.32.47"}, attempts: 1, server: 1}, nil
		default:
			return resolution{addresses: []string{"192.0.2.10"}, attempts: 1, server: 1}, nil
		}
	}

	probe := func(_ context.Context, _, urlStr, _, _ string, _ time.Duration) (int, string, time.Duration, error) {
		switch urlStr {
		case "https://chatgpt.com/cdn-cgi/trace":
			return http.StatusOK, "ip=1.2.3.4\nloc=NL\ncolo=AMS\n", 42 * time.Millisecond, nil
		case "https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist":
			return http.StatusUnauthorized, "", 35 * time.Millisecond, nil
		case "https://claude.ai/":
			return http.StatusForbidden, "", 30 * time.Millisecond, nil
		default:
			return http.StatusOK, "", 25 * time.Millisecond, nil
		}
	}

	res, err := checkServices(context.Background(), "RU", smokeTargets(), lookup, probe)
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 8 {
		t.Fatalf("expected 8 targets, got %d", len(res))
	}
	byTarget := map[string]SmokeResult{}
	for _, r := range res {
		byTarget[r.Target] = r
	}
	if !byTarget["Gemini"].ViaSmartDNS || byTarget["Gemini"].Detail != "SmartDNS" {
		t.Fatalf("expected Gemini SmartDNS detection, got %+v", byTarget["Gemini"])
	}
	if byTarget["Antigravity API"].ViaSmartDNS || byTarget["Antigravity API"].Status != "auth_required" {
		t.Fatalf("expected direct Google + 401 auth_required on Antigravity API, got %+v", byTarget["Antigravity API"])
	}
	if !byTarget["ChatGPT"].ViaSmartDNS || byTarget["ChatGPT"].Detail != "NL/AMS" {
		t.Fatalf("expected ChatGPT SmartDNS NL/AMS trace, got %+v", byTarget["ChatGPT"])
	}
	if byTarget["Claude"].Status != "blocked_or_waf" {
		t.Fatalf("expected Claude 403 -> blocked_or_waf, got %+v", byTarget["Claude"])
	}
}

func TestCheckTargetIPv6ModeHandlesNoAAAAAndSmartDNS(t *testing.T) {
	lookup4 := func(_ context.Context, _ string) (resolution, error) {
		return resolution{addresses: []string{"142.250.74.10"}, attempts: 1, server: 1}, nil
	}
	lookup6 := func(_ context.Context, host string) (resolution, error) {
		if host == "gemini.google.com" {
			return resolution{addresses: []string{"2a01:4f8:1234::5"}, attempts: 1, server: 1}, nil
		}
		return resolution{attempts: 1}, errNoAddressRecord
	}
	probe := func(_ context.Context, _, urlStr, pinIP, _ string, _ time.Duration) (int, string, time.Duration, error) {
		if urlStr == "https://gemini.google.com/" && pinIP == "2a01:4f8:1234::5" {
			return http.StatusOK, "", 20 * time.Millisecond, nil
		}
		return http.StatusOK, "", 15 * time.Millisecond, nil
	}

	targets := []smokeTarget{
		{label: "Gemini", host: "gemini.google.com", url: "https://gemini.google.com/", method: "HEAD", isAI: true},
		{label: "Gemini [IPv6]", host: "gemini.google.com", url: "https://gemini.google.com/", method: "HEAD", isAI: true, v6Only: true},
		{label: "Discord [IPv6]", host: "discord.com", url: "https://discord.com/", method: "HEAD", v6Only: true},
	}

	res, err := checkServicesSplit(context.Background(), "RU", targets, lookup4, lookup6, probe)
	if err != nil {
		t.Fatal(err)
	}
	if !res[1].ViaSmartDNS || res[1].Resolved != "2a01:4f8:1234::5" || res[1].Status != "ok" {
		t.Fatalf("expected Gemini [IPv6] SmartDNS ok, got %+v", res[1])
	}
	if res[2].Status != "no_aaaa" || res[2].Err != "" {
		t.Fatalf("expected Discord [IPv6] -> no_aaaa cleanly, got %+v", res[2])
	}
}
