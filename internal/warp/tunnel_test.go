package warp

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
)

func TestHandshakeOutcomes(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	err := waitForHandshake(ctx, time.Hour, func() (string, error) {
		cancel()
		return handshakeKey + "0\n", nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled handshake: %v", err)
	}
	if err := waitForHandshake(t.Context(), 0, nil); !errors.Is(err, ErrHandshakeTimeout) {
		t.Fatalf("caller timeout: %v", err)
	}
	if err := waitForHandshake(t.Context(), time.Second, func() (string, error) {
		return "", net.ErrClosed
	}); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("lost device failure: %v", err)
	}
	if err := waitForHandshake(t.Context(), time.Second, func() (string, error) {
		return handshakeKey + "1\n", nil
	}); err != nil {
		t.Fatalf("handshake not detected: %v", err)
	}
}

func TestCancelledOperationsDoNotStart(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := ConnectTunnel(ctx, Account{}, Obfuscation{}, "", 0, nil, 0); !errors.Is(err, context.Canceled) {
		t.Fatalf("connect: %v", err)
	}
	if _, err := ScanEndpoints(ctx, Account{}, Obfuscation{}, ScanOptions{}, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("scan: %v", err)
	}
	if _, loss := (&Tunnel{}).pingInside(ctx, netip.Addr{}, 1, time.Hour); loss != 1 {
		t.Fatal("cancelled ping reported a reply")
	}
}

func TestTraceRequiresValidResponse(t *testing.T) {
	const trace = "ip=192.0.2.1\nloc=DE\ncolo=FRA\nwarp=on\n"
	for _, tt := range []struct {
		status int
		body   string
		ok     bool
	}{
		{200, trace, true},
		{403, trace, false},
		{302, trace, false},
		{200, trace + strings.Repeat("x", 4096), false},
		{200, "colo=FRA\nip=invalid", false},
		{200, "ip=192.0.2.1", false},
	} {
		tun := Tunnel{client: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return reply(tt.status, tt.body)
		})}}
		meta, _, err := tun.FetchTrace(t.Context(), time.Second)
		if (err == nil) != tt.ok || (tt.ok && (meta.Loc != "DE" || meta.Colo != "FRA" || meta.Warp != "on")) {
			t.Errorf("unexpected trace result for %d: %v", tt.status, err)
		}
	}
}

func TestEndpointValidation(t *testing.T) {
	for _, endpoint := range []string{
		"", "example.org:8080", "127.0.0.1:8080", "[2001:db8::1]:8080",
		"0.0.0.0:80", "255.255.255.255:88", "224.0.0.1:88", "192.0.2.10:0",
		"192.0.2.10:99999", "192.0.2.10:88\nother=value",
	} {
		if err := ValidateEndpoint(endpoint); err == nil {
			t.Errorf("accepted endpoint %q", endpoint)
		}
	}
	if err := ValidateEndpoint("192.0.2.1:65535"); err != nil {
		t.Error(err)
	}
}

func TestValidateScanOptions(t *testing.T) {
	for _, opts := range []ScanOptions{
		{Workers: -1}, {Workers: 33}, {MTU: 575}, {MTU: 1501},
		{PingCount: 21}, {SamplePerPool: 254}, {Timeout: -time.Second},
		{ExtraTargets: []string{"192.0.2.1:0"}}, {ExtraTargets: []string{"127.0.0.1"}},
	} {
		if err := ValidateScanOptions(opts); err == nil {
			t.Errorf("accepted invalid options: %+v", opts)
		}
	}
	if err := ValidateScanOptions(ScanOptions{ExtraTargets: []string{"192.0.2.1", "192.0.2.2:5555"}}); err != nil {
		t.Error(err)
	}
}

func TestUnsafeValuesRejectedBeforeDeviceSetup(t *testing.T) {
	for _, o := range []Obfuscation{
		{Jmin: 20, Jmax: 10}, {H1: -1}, {H1: 2}, {H1: 9, H2: 9}, {S2: -1}, {S4: 1}, {Version: "n/a"},
		{I1: "first\nsecond"}, {I2: strings.Repeat("x", 8193)},
		{ContentPadding: "99-20"}, {KeepaliveTimeout: "3 "}, {RekeyTimeout: "5--8"},
		{Version: VersionAWG15, EmitS3S4: true}, {Version: VersionAWG15, AWG30: true},
		{Version: VersionAWG20, ContentPadding: "3"}, {Version: VersionAWG20, RandomTrailers: true},
		{Version: VersionAWG30}, {Version: VersionAWG30, AWG30: true, DisableCookies: true},
		{Version: VersionAWG31, AWG30: true}, {Version: VersionAWG31, AWG31: true},
	} {
		if err := ValidateObfuscation(o); err == nil {
			t.Fatal("invalid obfuscation accepted")
		}
	}
	for _, version := range []string{VersionAWG15, VersionAWG20, VersionAWG30, VersionAWG31} {
		preset, err := PresetObfuscation(version, "none")
		if err != nil {
			t.Fatal(err)
		}
		if err := ValidateObfuscation(preset); err != nil {
			t.Errorf("preset %s: %v", version, err)
		}
	}
}

func TestIsolatedTunnelOpenClose(t *testing.T) {
	// No peer or endpoint is configured. This exercises the real device's
	// initialization and cleanup without sending packets to the Internet.
	account := testAccount(t)
	obf, err := PresetObfuscation(VersionAWG20, "none")
	if err != nil {
		t.Fatal(err)
	}
	tun, err := OpenTunnelWithMTU(account, obf, 0, nil, 1300)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tun.Close)
	if tun.Net() == nil || !tun.ipv6 {
		t.Fatal("incomplete in-memory tunnel")
	}
	tun.Close()
	tun.Close()
}

func TestProbeRejectsIncompatibleInputs(t *testing.T) {
	for _, tc := range [][2]string{
		{"http://example.org/", ""},
		{"https://example.org/", "not-an-address"},
		{"https://example.org/", "2001:db8::1"},
	} {
		if _, _, _, err := (&Tunnel{}).ProbeHTTPS(t.Context(), "GET", tc[0], tc[1], "", time.Second); err == nil {
			t.Fatalf("unexpected successful probe for %s", tc[0])
		}
	}
}

func TestBindReopenKeepsOldReceiverClosed(t *testing.T) {
	b := newLiteBind(0)
	t.Cleanup(func() { _ = b.Close() })
	if err := b.Send(nil, nil); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("send on unopened socket: %v", err)
	}
	old, _, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.Open(0); err == nil {
		t.Fatal("second open would leak socket")
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if err := b.Close(); err != nil {
		t.Fatalf("double close: %v", err)
	}
	if _, _, err := b.Open(0); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := old[0]([][]byte{make([]byte, 64)}, make([]int, 1), make([]conn.Endpoint, 1))
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("stale receiver returned %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("stale receiver blocked on new socket")
	}
}
