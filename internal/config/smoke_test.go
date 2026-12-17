package config

import (
	"context"
	"errors"
	"golang.org/x/net/dns/dnsmessage"
	"slices"
	"testing"
	"time"
	"warpforge/internal/dnswire"
)

func TestSelectedDNSFallback(t *testing.T) {
	servers := []string{"192.0.2.1", "192.0.2.2"}
	var calls []string
	ask := func(ctx context.Context, server, name string, qtype dnsmessage.Type, budget time.Duration) ([]string, error) {
		if budget >= 5*time.Second || budget <= 0 || qtype != dnsmessage.TypeA {
			t.Fatal("wrong DNS budget or type")
		}
		calls = append(calls, server)
		if server == servers[0] {
			return nil, context.DeadlineExceeded
		}
		return []string{"192.0.2.42"}, nil
	}
	found, err := lookupSelected(t.Context(), servers, "test.invalid", false, ask)
	if err != nil || !slices.Equal(calls, servers) || found.attempts != 2 || found.server != 2 || found.addresses[0] != "192.0.2.42" {
		t.Fatalf("fallback failure %+v %v", found, err)
	}
	calls = nil
	_, err = lookupSelected(t.Context(), servers[:1], "test.invalid", false, ask)
	if !errors.Is(err, context.DeadlineExceeded) || !slices.Equal(calls, []string{servers[0], servers[0]}) {
		t.Errorf("unselected DNS used %v %v", calls, err)
	}
}

func TestSelectedDNSCancellationAndNXDOMAIN(t *testing.T) {
	for _, stop := range []error{context.Canceled, dnswire.ErrName} {
		ctx, cancel := context.WithCancel(t.Context())
		calls := 0
		ask := func(ctx context.Context, server, name string, typ dnsmessage.Type, budget time.Duration) ([]string, error) {
			calls++
			if stop == context.Canceled {
				cancel()
			}
			return nil, stop
		}
		_, err := lookupSelected(ctx, []string{"192.0.2.3", "192.0.2.4"}, "x.invalid", true, ask)
		cancel()
		if calls != 1 || !errors.Is(err, stop) {
			t.Fatalf("did not stop after %v: %v %d", stop, err, calls)
		}
	}
}

func TestIPv6OnlyTarget(t *testing.T) {
	ask := func(ctx context.Context, server, name string, typ dnsmessage.Type, budget time.Duration) ([]string, error) {
		if typ == dnsmessage.TypeAAAA {
			return []string{"2001:db8::3"}, nil
		}
		return nil, nil
	}
	found, err := lookupSelected(t.Context(), []string{"192.0.2.3"}, "x.invalid", true, ask)
	if err != nil || found.server != 1 || found.attempts != 2 || !slices.Equal(found.addresses, []string{"2001:db8::3"}) {
		t.Fatalf("IPv6 resolution %v %v", found, err)
	}
}

func TestParallelChecksKeepOrder(t *testing.T) {
	ready := make(chan struct{})
	lookup := func(ctx context.Context, host string) (resolution, error) {
		if host == "slow.invalid" {
			select {
			case <-ready:
			case <-ctx.Done():
				return resolution{}, ctx.Err()
			}
		} else {
			close(ready)
		}
		return resolution{addresses: []string{"192.0.2.42"}, server: 2, attempts: 2}, nil
	}
	probe := func(ctx context.Context, method, url, pin, body string, timeout time.Duration) (int, string, time.Duration, error) {
		return 200, "", time.Millisecond, nil
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	targets := []smokeTarget{{label: "slow", host: "slow.invalid"}, {label: "fast", host: "fast.invalid"}}
	got, err := checkServices(ctx, targets, lookup, probe)
	if err != nil || len(got) != 2 || got[0].Target != "slow" || got[1].Target != "fast" || got[0].DNSServer != 2 || got[1].Code != 200 {
		t.Fatalf("wrong results %v %v", got, err)
	}
	cancel()
	if got, err := checkServices(ctx, targets, nil, nil); !errors.Is(err, context.Canceled) || len(got) != 0 {
		t.Fatal("cancelled checks returned results")
	}
}
