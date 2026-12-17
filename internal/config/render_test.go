package config

import (
	"strings"
	"testing"

	"warpforge/internal/warp"
)

func TestInvalidProfile(t *testing.T) {
	base := RenderOptions{Endpoint: "192.0.2.1:443", MTU: 1280, DNS: []string{"1.1.1.1"}}
	for _, change := range []func(*RenderOptions){
		func(o *RenderOptions) { o.IPv6 = true },
		func(o *RenderOptions) { o.DNS = []string{"2001:db8::1"} },
		func(o *RenderOptions) { o.AllowedIPs = "::/0" },
		func(o *RenderOptions) { o.AllowedIPs = "192.0.2.1/33" },
		func(o *RenderOptions) { o.Endpoint = "[2001:db8::1]:443" },
		func(o *RenderOptions) { o.Keepalive = 70000 },
	} {
		opts := base
		change(&opts)
		if err := opts.Validate(warp.Account{}, warp.Obfuscation{Version: "2.0"}); err == nil {
			t.Fatalf("accepted invalid profile: %+v", opts)
		}
	}
}

func TestRenderAmneziaWGVersions(t *testing.T) {
	acct := warp.Account{
		PrivateKey:    "PRIVKEY=",
		PeerPublicKey: "PUBKEY=",
		IPv4:          "172.16.0.2",
		IPv6:          "2606:4700::2",
	}

	obf15, err := warp.PresetObfuscation(warp.VersionAWG15, "quic")
	if err != nil {
		t.Fatal(err)
	}
	cfg15 := RenderAmneziaWG(acct, obf15, RenderOptions{
		Endpoint:  "162.159.192.248:2408",
		DNS:       []string{"1.1.1.1", "1.0.0.1"},
		Keepalive: 25,
	})
	if strings.Contains(cfg15, "S3 =") || strings.Contains(cfg15, "RandomTrailers") || strings.Contains(cfg15, "ContentPaddingAddition") {
		t.Fatalf("AWG 1.5 should not include S3/3.0/3.1 fields:\n%s", cfg15)
	}
	if !strings.Contains(cfg15, "PersistentKeepalive = 25\n") {
		t.Fatalf("expected PersistentKeepalive = 25:\n%s", cfg15)
	}

	obf31, err := warp.PresetObfuscation(warp.VersionAWG31, "sip")
	if err != nil {
		t.Fatal(err)
	}
	obf31.RekeyAfterTime = "120"
	cfg31 := RenderAmneziaWG(acct, obf31, RenderOptions{
		Endpoint:  "162.159.192.248:2408",
		DNS:       []string{"5.175.161.3"},
		IPv6:      true,
		Keepalive: 0,
	})
	for _, want := range []string{
		"S3 = 0",
		"I1 =",
		"I2 =",
		"ContentPaddingAddition = 27-97",
		"RekeyAfterTime = 120",
		"RandomTrailers = on",
		"DisableCookies = on",
		"AllowedIPs = 0.0.0.0/0, ::/0",
	} {
		if !strings.Contains(cfg31, want) {
			t.Fatalf("AWG 3.1 missing %q in:\n%s", want, cfg31)
		}
	}
	if strings.Contains(cfg31, "PersistentKeepalive") {
		t.Fatalf("Keepalive=0 should omit PersistentKeepalive:\n%s", cfg31)
	}
}
