package dns

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"warpforge/internal/fileutil"
)

const DefaultProvidersFile = "dns-providers.json"

// ProviderSpec defines a DNS service and its IP pool (or hostname to resolve).
type ProviderSpec struct {
	Key        string   `json:"key"`
	Label      string   `json:"label"`
	Host       string   `json:"host,omitempty"`
	StaticIPs  []string `json:"static_ips,omitempty"`
	IsStandard bool     `json:"standard"`
	KnownNote  string   `json:"note,omitempty"`
}

// DefaultProviders lists supported SmartDNS pools and standard public resolvers.
var DefaultProviders = []ProviderSpec{
	{
		Key:   "geohide",
		Label: "Geohide DNS",
		StaticIPs: []string{
			"5.175.161.3",
			"5.175.161.40",
			"37.221.93.128",
			"37.221.93.141",
			"31.25.239.132",
			"143.20.64.192",
			"45.13.237.213",
		},
	},
	{Key: "wlrus", Label: "dns.wlrus.cfd", Host: "dns.wlrus.cfd"},
	{Key: "bezmezhau", Label: "dns.bezmezhau.com", Host: "dns.bezmezhau.com"},
	{Key: "webshift", Label: "d.webshiftvpn.ru", Host: "d.webshiftvpn.ru"},
	{Key: "dagami", Label: "dns.dagami.ru", Host: "dns.dagami.ru"},
	{Key: "malw", Label: "dns.malw.link", Host: "dns.malw.link"},
	{Key: "geodema", Label: "dns.geodema.love", Host: "dns.geodema.love"},
	{Key: "dns-ai", Label: "dns.dns-ai.ru", Host: "dns.dns-ai.ru", KnownNote: "often RU-IP only"},
	{Key: "magicdns", Label: "dns.magicdns.ru", Host: "dns.magicdns.ru"},
	{Key: "zapret", Label: "dns.zapret.moe", Host: "dns.zapret.moe", KnownNote: "often DoH-only"},
	{Key: "cloudflare", Label: "Cloudflare", StaticIPs: []string{"1.1.1.1", "1.0.0.1"}, IsStandard: true},
	{Key: "google", Label: "Google DNS", StaticIPs: []string{"8.8.8.8", "8.8.4.4"}, IsStandard: true},
	{Key: "quad9", Label: "Quad9", StaticIPs: []string{"9.9.9.9"}, IsStandard: true},
}

var directGooglePrefixes = []string{
	"142.250.", "142.251.", "172.217.", "216.58.", "64.233.", "74.125.", "192.178.",
}

// IsDirectGoogleIP reports whether ip belongs to Google's direct address ranges
// rather than a SmartDNS SNI-proxy node.
func IsDirectGoogleIP(ip string) bool {
	if addr, err := netip.ParseAddr(strings.TrimSpace(ip)); err == nil && addr.Is6() {
		return strings.HasPrefix(addr.String(), "2a00:1450:") ||
			strings.HasPrefix(addr.String(), "2607:f8b0:") ||
			strings.HasPrefix(addr.String(), "2001:4860:")
	}
	for _, p := range directGooglePrefixes {
		if strings.HasPrefix(ip, p) {
			return true
		}
	}
	return false
}

// LoadProviders reads provider specs from path (or executable dir fallback), returning DefaultProviders if absent.
func LoadProviders(path string) []ProviderSpec {
	list, err := LoadProvidersChecked(path)
	if err != nil {
		out := make([]ProviderSpec, len(DefaultProviders))
		copy(out, DefaultProviders)
		return out
	}
	return list
}

// LoadProvidersChecked reads provider specs cleanly, distinguishing corrupt JSON from an absent file.
func LoadProvidersChecked(path string) ([]ProviderSpec, error) {
	explicit := strings.TrimSpace(path) != "" && path != DefaultProvidersFile
	var candidates []string
	if strings.TrimSpace(path) != "" {
		candidates = append(candidates, path)
	}
	if !explicit {
		candidates = append(candidates, DefaultProvidersFile)
		if exe, err := os.Executable(); err == nil {
			candidates = append(candidates, filepath.Join(filepath.Dir(exe), DefaultProvidersFile))
		}
	}

	for _, c := range candidates {
		data, err := os.ReadFile(c)
		if err != nil {
			if explicit || !os.IsNotExist(err) {
				return nil, err
			}
			continue
		}
		var list []ProviderSpec
		if err := json.Unmarshal(data, &list); err != nil {
			return nil, fmt.Errorf("%s: invalid JSON: %w", c, err)
		}
		if len(list) == 0 {
			return nil, fmt.Errorf("%s: empty DNS provider list", c)
		}
		return list, nil
	}
	if explicit {
		return nil, errors.New("DNS provider file not found")
	}
	out := make([]ProviderSpec, len(DefaultProviders))
	copy(out, DefaultProviders)
	return out, nil
}

// SaveProviders writes the provider list atomically (preferring the existing file location).
func SaveProviders(path string, list []ProviderSpec) error {
	if _, err := LoadProvidersChecked(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	if len(list) == 0 {
		return errors.New("empty DNS provider list")
	}
	if strings.TrimSpace(path) == "" || path == DefaultProvidersFile {
		target := DefaultProvidersFile
		if _, err := os.Stat(target); err != nil {
			if exe, eerr := os.Executable(); eerr == nil {
				exeFile := filepath.Join(filepath.Dir(exe), DefaultProvidersFile)
				if _, est := os.Stat(exeFile); est == nil {
					target = exeFile
				}
			}
		}
		path = target
	}
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	return fileutil.WriteFileAtomic(path, data, 0644)
}

// FindProvider matches a provider by key or substring in LoadProviders("").
func FindProvider(query string) (ProviderSpec, bool) {
	return FindProviderIn(LoadProviders(""), query)
}

// FindProviderIn matches a provider by key, label, or host in the supplied slice.
func FindProviderIn(list []ProviderSpec, query string) (ProviderSpec, bool) {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return ProviderSpec{}, false
	}
	for _, p := range list {
		if strings.ToLower(p.Key) == q || strings.ToLower(p.Label) == q || strings.ToLower(p.Host) == q {
			return p, true
		}
	}
	for _, p := range list {
		if strings.Contains(strings.ToLower(p.Key), q) || strings.Contains(strings.ToLower(p.Label), q) {
			return p, true
		}
	}
	return ProviderSpec{}, false
}
