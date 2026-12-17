package config

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"warpforge/internal/warp"
)

// NormalizeDNS canonicalizes and deduplicates addresses without changing priority.
// Empty input is an error: testing a built-in resolver instead would misrepresent
// the exported profile.
func NormalizeDNS(servers []string) ([]string, error) {
	if len(servers) == 0 {
		return nil, errors.New("at least one DNS server is required")
	}
	out := make([]string, 0, len(servers))
	seen := make(map[netip.Addr]bool)
	for i, value := range servers {
		ip, err := netip.ParseAddr(strings.TrimSpace(value))
		ip = ip.Unmap()
		if err != nil || ip.Zone() != "" || !ip.IsGlobalUnicast() {
			return nil, fmt.Errorf("DNS entry %d must be a unicast IP address", i+1)
		}
		if !seen[ip] {
			out = append(out, ip.String())
			seen[ip] = true
		}
	}
	return out, nil
}

func normalizeRoutes(value string, ipv6 bool) (string, error) {
	if strings.TrimSpace(value) == "" {
		return "", nil
	}
	var routes []string
	seen := map[netip.Prefix]bool{}
	for i, raw := range strings.Split(value, ",") {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil || prefix.Addr().Is4In6() || prefix != prefix.Masked() {
			return "", fmt.Errorf("AllowedIPs entry %d must be a CIDR network prefix", i+1)
		}
		if prefix.Addr().Is6() && !ipv6 {
			return "", errors.New("IPv6 in AllowedIPs requires IPv6 to be enabled")
		}
		if !seen[prefix] {
			routes = append(routes, prefix.String())
			seen[prefix] = true
		}
	}
	return strings.Join(routes, ", "), nil
}

// ValidateEndpoint uses the same address rules as the tunnel's network bind.
func ValidateEndpoint(value string) error {
	return warp.ValidateEndpoint(value)
}

// ValidateRenderEndpoint permits an IPv6 peer for external clients.
// The built-in UDP4 tunnel requires an IPv4 peer even in dual-stack mode.
func ValidateRenderEndpoint(value string) error {
	ep, err := netip.ParseAddrPort(value)
	if err != nil || ep.Port() == 0 || !ep.Addr().IsGlobalUnicast() || ep.Addr().Zone() != "" || ep.Addr().Is4In6() {
		return errors.New("invalid peer: expected a unicast IP address and port 1..65535")
	}
	return nil
}

func normalizeOptions(opts RenderOptions, complete bool, validatePeer func(string) error) (RenderOptions, error) {
	if err := warp.ValidateMTU(opts.MTU); err != nil {
		return opts, err
	}
	if opts.IPv6 && opts.MTU != 0 && opts.MTU < 1280 {
		return opts, errors.New("IPv6 requires MTU >= 1280")
	}
	if opts.Keepalive < -1 || opts.Keepalive > 65535 {
		return opts, errors.New("keepalive must be -1 (default) or 0..65535 seconds")
	}
	if complete || opts.Endpoint != "" {
		if err := validatePeer(opts.Endpoint); err != nil {
			return opts, err
		}
	}
	var err error
	if complete || len(opts.DNS) != 0 {
		opts.DNS, err = NormalizeDNS(opts.DNS)
		if err != nil {
			return opts, err
		}
		for _, ip := range opts.DNS {
			if !opts.IPv6 && strings.Contains(ip, ":") {
				return opts, errors.New("IPv6 DNS requires IPv6 to be enabled")
			}
		}
	}
	opts.AllowedIPs, err = normalizeRoutes(opts.AllowedIPs, opts.IPv6)
	return opts, err
}

// ValidatePreset checks user input before registration. The program can still
// choose the endpoint and DNS later if the user left those fields empty.
func ValidatePreset(opts RenderOptions) error {
	_, err := normalizeOptions(opts, false, ValidateEndpoint)
	return err
}

// ValidateOptions checks the final settings, including selected endpoint and DNS.
func ValidateOptions(opts RenderOptions) error {
	_, err := normalizeOptions(opts, true, ValidateEndpoint)
	return err
}

// RenderValidated validates every section before producing a profile with secrets.
func RenderValidated(acct warp.Account, obf warp.Obfuscation, opts RenderOptions) (string, error) {
	normalized, err := normalizeOptions(opts, true, ValidateRenderEndpoint)
	if err != nil {
		return "", err
	}
	if err := warp.ValidateAccount(acct); err != nil {
		return "", err
	}
	if opts.IPv6 && acct.IPv6 == "" {
		return "", errors.New("the WARP account has no IPv6 address")
	}
	if err := warp.ValidateObfuscation(obf); err != nil {
		return "", err
	}
	return RenderAmneziaWG(acct, obf, normalized), nil
}
