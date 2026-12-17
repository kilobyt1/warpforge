package main

import (
	"encoding/json"
	"net"
	"strings"
	"testing"
)

func TestNonNilStringsSerializesAsEmptyArray(t *testing.T) {
	b, err := json.Marshal(nonNilStrings(nil))
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "[]" {
		t.Fatalf("expected [], got %s", string(b))
	}
}

func TestDetectActiveVPNInterfacesNeverNil(t *testing.T) {
	ifaces := detectActiveVPNInterfaces()
	if ifaces == nil {
		t.Fatal("detectActiveVPNInterfaces returned nil slice")
	}
	b, err := json.Marshal(map[string]any{"active_vpn": ifaces})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "null") {
		t.Fatalf("expected non-null active_vpn JSON, got %s", string(b))
	}
}

func TestIsRoutableInterfaceIPFiltersSystemUTUN(t *testing.T) {
	if isRoutableInterfaceIP(net.ParseIP("fe80::1")) {
		t.Fatal("expected link-local IPv6 to be ignored for system utun")
	}
	if isRoutableInterfaceIP(net.ParseIP("169.254.1.2")) {
		t.Fatal("expected link-local IPv4 to be ignored")
	}
	if !isRoutableInterfaceIP(net.ParseIP("172.16.0.2")) {
		t.Fatal("expected WARP tunnel IP 172.16.0.2 to count as active VPN")
	}
}
