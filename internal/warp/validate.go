package warp

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// ValidateAccount checks the data needed by the tunnel and configuration file.
// Manual imports may omit the registration credentials used for key rotation.
func ValidateAccount(a Account) error {
	if _, err := decodeKey(a.PrivateKey); err != nil {
		return fmt.Errorf("invalid account private key: %w", err)
	}
	if _, err := decodeKey(a.PeerPublicKey); err != nil {
		return fmt.Errorf("invalid peer public key: %w", err)
	}
	if _, err := accountAddresses(a); err != nil {
		return err
	}
	if a.ID != "" || a.Token != "" {
		return validateCredentials(a)
	}
	return nil
}

func validateCredentials(a Account) error {
	if a.ID == "" || a.Token == "" {
		return errors.New("missing WARP device ID or token")
	}
	if a.ID == "." || a.ID == ".." || strings.ContainsAny(a.ID, "/\\?#%") {
		return errors.New("invalid WARP device ID")
	}
	for _, field := range []string{a.ID, a.Token} {
		for _, c := range field {
			if c < '!' || c > '~' {
				return errors.New("invalid character in WARP device ID or token")
			}
		}
	}
	return nil
}

// ValidateKey checks the encoded key without including its contents in errors.
func ValidateKey(s string) error {
	_, err := decodeKey(s)
	return err
}

func decodeKey(s string) ([]byte, error) {
	const invalid = "expected a nonzero 32-byte key in base64"
	if len(s) != 44 {
		return nil, errors.New(invalid)
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || len(raw) != 32 || [32]byte(raw) == [32]byte{} {
		return nil, errors.New(invalid)
	}
	return raw, nil
}

func accountAddresses(a Account) ([]netip.Addr, error) {
	v4, err := netip.ParseAddr(strings.TrimSuffix(a.IPv4, "/32"))
	if err != nil || !v4.Is4() || !v4.IsGlobalUnicast() {
		return nil, errors.New("invalid WARP IPv4 address (expected IPv4 or IPv4/32)")
	}
	ips := []netip.Addr{v4}
	if a.IPv6 != "" {
		v6, err := netip.ParseAddr(strings.TrimSuffix(a.IPv6, "/128"))
		if err != nil || !v6.Is6() || v6.Is4In6() || !v6.IsGlobalUnicast() || v6.Zone() != "" {
			return nil, errors.New("invalid WARP IPv6 address (expected IPv6 or IPv6/128)")
		}
		ips = append(ips, v6)
	}
	return ips, nil
}

// ValidateEndpoint matches the UDP4 bind used for the outer tunnel.
func ValidateEndpoint(endpoint string) error {
	ep, err := netip.ParseAddrPort(endpoint)
	if err != nil || !ep.Addr().Is4() || !ep.Addr().IsGlobalUnicast() || ep.Port() == 0 {
		return errors.New("invalid endpoint: expected a unicast IPv4 address and port 1..65535")
	}
	return nil
}

// ValidateMTU accepts zero as a request for the default MTU.
func ValidateMTU(mtu int) error {
	if mtu != 0 && (mtu < 576 || mtu > 1500) {
		return errors.New("MTU must be between 576 and 1500")
	}
	return nil
}

// EffectiveHeaders matches the device defaults when a header is omitted.
func (o Obfuscation) EffectiveHeaders() [4]int {
	headers := [4]int{o.H1, o.H2, o.H3, o.H4}
	for i, value := range headers {
		if value == 0 {
			headers[i] = i + 1
		}
	}
	return headers
}

// ValidateObfuscation checks values shared by the UAPI and the exported config.
// Reject malformed or multiline values before constructing either format.
func ValidateObfuscation(o Obfuscation) error {
	switch o.Version {
	case "", VersionAWG15, VersionAWG20, VersionAWG30, VersionAWG31:
	default:
		return errors.New("unsupported AWG version")
	}
	if o.Version != "" {
		if o.AWG30 != (o.Version == VersionAWG30 || o.Version == VersionAWG31) || o.AWG31 != (o.Version == VersionAWG31) {
			return errors.New("AWG feature flags do not match the requested version")
		}
		if o.Version == VersionAWG15 && o.EmitS3S4 {
			return errors.New("S3/S4 require AWG 2.0 or later")
		}
	}
	if !o.AWG31 && (o.RandomTrailers || o.DisableCookies) {
		return errors.New("RandomTrailers and DisableCookies require AWG 3.1")
	}
	if o.Jc < 0 || o.Jc > 128 || o.Jmin < 0 || o.Jmax < o.Jmin || o.Jmax > 1500 {
		return errors.New("expected Jc in 0..128 and 0 <= Jmin <= Jmax <= 1500")
	}
	for i, value := range []int{o.S1, o.S2, o.S3, o.S4} {
		if value < 0 || value > 1500 {
			return fmt.Errorf("S%d must be between 0 and 1500", i+1)
		}
	}
	if !o.EmitS3S4 && (o.S3 != 0 || o.S4 != 0) {
		return errors.New("enable S3/S4 to use nonzero S3 or S4")
	}
	headers := o.EffectiveHeaders()
	for i, value := range headers {
		if value < 0 || uint64(value) > 1<<32-1 {
			return fmt.Errorf("H%d must be an unsigned 32-bit value", i+1)
		}
		for j := 0; j < i; j++ {
			if headers[j] == value {
				return fmt.Errorf("H%d and H%d must be distinct", j+1, i+1)
			}
		}
	}
	for i, value := range []string{o.I1, o.I2} {
		if len(value) > 8192 || strings.ContainsAny(value, "\x00\r\n") {
			return fmt.Errorf("I%d must be a single line of at most 8192 bytes", i+1)
		}
	}
	for _, f := range []struct{ name, value string }{
		{"ContentPaddingAddition", o.ContentPadding},
		{"RekeyAfterTime", o.RekeyAfterTime},
		{"RekeyTimeout", o.RekeyTimeout},
		{"RejectAfterTime", o.RejectAfterTime},
		{"KeepaliveTimeout", o.KeepaliveTimeout},
		{"MaxHandshakeAttempts", o.MaxHandshakeAttempts},
	} {
		if !o.AWG30 && !o.AWG31 && f.value != "" && f.value != "0" {
			return fmt.Errorf("%s requires AWG 3.0 or later", f.name)
		}
		if f.value != "" && !validRange(f.value) {
			return fmt.Errorf("%s must be an unsigned integer or an ascending integer range", f.name)
		}
	}
	return nil
}

func validRange(value string) bool {
	minStr, maxStr, ranged := strings.Cut(value, "-")
	lo, err := strconv.ParseUint(minStr, 10, 32)
	if err != nil || !ranged {
		return err == nil
	}
	hi, err := strconv.ParseUint(maxStr, 10, 32)
	return err == nil && lo <= hi
}
