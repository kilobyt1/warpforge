package config

import (
	"fmt"
	"net/netip"
	"strings"

	"warpforge/internal/warp"
)

// RenderOptions controls AmneziaWG .conf generation.
type RenderOptions struct {
	Endpoint   string   `json:"endpoint"`
	DNS        []string `json:"dns"`
	IPv6       bool     `json:"ipv6"`
	MTU        int      `json:"mtu"`
	Keepalive  int      `json:"keepalive"` // 0 = omit, <0 = default (25)
	AllowedIPs string   `json:"allowed_ips,omitempty"`
}

// NormalizeDNS trims and validates configured DNS IPs.
func NormalizeDNS(raw []string) ([]string, error) {
	seen := make(map[string]bool)
	var out []string
	for _, item := range raw {
		s := strings.TrimSpace(item)
		if s == "" {
			continue
		}
		addr, err := netip.ParseAddr(s)
		if err != nil || !addr.IsGlobalUnicast() || addr.Zone() != "" || addr.Is4In6() {
			return nil, fmt.Errorf("invalid DNS IP %q", s)
		}
		norm := addr.String()
		if !seen[norm] {
			seen[norm] = true
			out = append(out, norm)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("at least one DNS server IP is required")
	}
	return out, nil
}

func (o *RenderOptions) Validate(acct warp.Account, obf warp.Obfuscation) error {
	ep, err := netip.ParseAddrPort(o.Endpoint)
	if err != nil || ep.Port() == 0 || !ep.Addr().Is4() || !ep.Addr().IsGlobalUnicast() {
		return fmt.Errorf("expected IPv4 endpoint with a nonzero port")
	}
	if o.MTU < 576 || o.MTU > 1500 || (o.IPv6 && o.MTU < 1280) || o.Keepalive < 0 || o.Keepalive > 65535 {
		return fmt.Errorf("invalid MTU or keepalive")
	}
	if o.IPv6 {
		ip, err := netip.ParseAddr(strings.Split(acct.IPv6, "/")[0])
		if err != nil || !ip.Is6() || ip.Is4In6() || !ip.IsGlobalUnicast() {
			return fmt.Errorf("IPv6 unavailable on WARP account")
		}
	}
	o.DNS, err = NormalizeDNS(o.DNS)
	if err != nil {
		return err
	}
	for _, s := range o.DNS {
		if !o.IPv6 && netip.MustParseAddr(s).Is6() {
			return fmt.Errorf("IPv6 DNS requires IPv6 enabled")
		}
	}
	if strings.TrimSpace(o.AllowedIPs) == "" {
		o.AllowedIPs = "0.0.0.0/0"
		if o.IPv6 {
			o.AllowedIPs += ", ::/0"
		}
	}
	routes := strings.Split(o.AllowedIPs, ",")
	for i, raw := range routes {
		p, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil || p.Addr().Is4In6() || (p.Addr().Is6() && !o.IPv6) {
			return fmt.Errorf("invalid or disabled AllowedIPs route %q", raw)
		}
		routes[i] = p.Masked().String()
	}
	o.AllowedIPs = strings.Join(routes, ", ")
	if obf.Jmin > obf.Jmax || obf.AWG31 != (obf.Version == "3.1") ||
		obf.AWG30 != (obf.Version == "3.0" || obf.Version == "3.1") {
		return fmt.Errorf("incompatible AWG settings")
	}
	for _, s := range []string{obf.I1, obf.I2, obf.ContentPadding, obf.RekeyAfterTime, obf.RekeyTimeout, obf.RejectAfterTime, obf.KeepaliveTimeout, obf.MaxHandshakeAttempts} {
		if strings.ContainsAny(s, "\r\n") {
			return fmt.Errorf("AWG values must fit on one line")
		}
	}
	return nil
}

// RenderAmneziaWG builds a clean AmneziaWG configuration file across 1.5 / 2.0 / 3.0 / 3.1.
func RenderAmneziaWG(acct warp.Account, obf warp.Obfuscation, opts RenderOptions) string {
	mtu := opts.MTU
	if mtu <= 0 {
		mtu = warp.TunnelMTU
	}

	addr := acct.IPv4
	if !strings.Contains(addr, "/") {
		addr += "/32"
	}
	if opts.IPv6 && acct.IPv6 != "" {
		v6 := acct.IPv6
		if !strings.Contains(v6, "/") {
			v6 += "/128"
		}
		addr += ", " + v6
	}

	allowed := strings.TrimSpace(opts.AllowedIPs)
	if allowed == "" {
		allowed = "0.0.0.0/0"
		if opts.IPv6 {
			allowed = "0.0.0.0/0, ::/0"
		}
	}

	keepalive := opts.Keepalive
	if keepalive < 0 {
		keepalive = warp.KeepaliveSec
	}

	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "Address = %s\n", addr)
	fmt.Fprintf(&b, "PrivateKey = %s\n", acct.PrivateKey)
	if len(opts.DNS) > 0 {
		fmt.Fprintf(&b, "DNS = %s\n", strings.Join(opts.DNS, ", "))
	}
	fmt.Fprintf(&b, "MTU = %d\n", mtu)
	fmt.Fprintf(&b, "S1 = %d\n", obf.S1)
	fmt.Fprintf(&b, "S2 = %d\n", obf.S2)
	if obf.EmitS3S4 || obf.S3 > 0 || obf.S4 > 0 {
		fmt.Fprintf(&b, "S3 = %d\n", obf.S3)
		fmt.Fprintf(&b, "S4 = %d\n", obf.S4)
	}
	fmt.Fprintf(&b, "Jc = %d\n", obf.Jc)
	fmt.Fprintf(&b, "Jmin = %d\n", obf.Jmin)
	fmt.Fprintf(&b, "Jmax = %d\n", obf.Jmax)
	fmt.Fprintf(&b, "H1 = %d\n", obf.H1)
	fmt.Fprintf(&b, "H2 = %d\n", obf.H2)
	fmt.Fprintf(&b, "H3 = %d\n", obf.H3)
	fmt.Fprintf(&b, "H4 = %d\n", obf.H4)
	if i1 := strings.TrimSpace(obf.I1); i1 != "" {
		i1 = strings.TrimPrefix(i1, "I1 = ")
		fmt.Fprintf(&b, "I1 = %s\n", i1)
	}
	if i2 := strings.TrimSpace(obf.I2); i2 != "" {
		i2 = strings.TrimPrefix(i2, "I2 = ")
		fmt.Fprintf(&b, "I2 = %s\n", i2)
	}

	if obf.AWG30 || obf.AWG31 {
		writeOpt(&b, "ContentPaddingAddition", obf.ContentPadding)
		writeOpt(&b, "RekeyAfterTime", obf.RekeyAfterTime)
		writeOpt(&b, "RekeyTimeout", obf.RekeyTimeout)
		writeOpt(&b, "RejectAfterTime", obf.RejectAfterTime)
		writeOpt(&b, "KeepaliveTimeout", obf.KeepaliveTimeout)
		writeOpt(&b, "MaxHandshakeAttempts", obf.MaxHandshakeAttempts)
	}
	if obf.AWG31 {
		if obf.RandomTrailers {
			b.WriteString("RandomTrailers = on\n")
		}
		if obf.DisableCookies {
			b.WriteString("DisableCookies = on\n")
		}
	}

	b.WriteString("\n[Peer]\n")
	fmt.Fprintf(&b, "PublicKey = %s\n", acct.PeerPublicKey)
	fmt.Fprintf(&b, "AllowedIPs = %s\n", allowed)
	fmt.Fprintf(&b, "Endpoint = %s\n", opts.Endpoint)
	if keepalive > 0 {
		fmt.Fprintf(&b, "PersistentKeepalive = %d\n", keepalive)
	}
	return b.String()
}

func writeOpt(b *strings.Builder, key, val string) {
	val = strings.TrimSpace(val)
	if val == "" || val == "0" {
		return
	}
	fmt.Fprintf(b, "%s = %s\n", key, val)
}
