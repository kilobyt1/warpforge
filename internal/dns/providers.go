package dns

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"warpforge/internal/config"
	"warpforge/internal/fileutil"
)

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

func validHost(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	// A string of digits and dots may be an invalid IPv4 address. Never
	// interpret it as a hostname and silently try public resolvers.
	if !strings.ContainsAny(host, "abcdefghijklmnopqrstuvwxyz") {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c == '-' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
				return false
			}
		}
	}
	return true
}

// NormalizeProviders validates a catalog before scanning or replacing a saved
// file. Returned slices are independent of the source and built-in defaults.
func NormalizeProviders(list []ProviderSpec) ([]ProviderSpec, error) {
	if len(list) == 0 {
		return nil, errors.New("DNS provider list is empty")
	}
	out := make([]ProviderSpec, 0, len(list))
	seen := make(map[string]bool)
	for i, p := range list {
		p.Key = strings.TrimSpace(p.Key)
		p.Label = strings.TrimSpace(p.Label)
		p.Host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(p.Host), "."))
		p.KnownNote = strings.TrimSpace(p.KnownNote)
		key := strings.ToLower(p.Key)
		if key == "" || key == "all" || strings.Contains(key, ",") || p.Label == "" ||
			strings.IndexFunc(p.Key+p.Label+p.KnownNote, unicode.IsControl) != -1 {
			return nil, fmt.Errorf("DNS provider %d needs a valid key and label", i+1)
		}
		if seen[key] {
			return nil, fmt.Errorf("duplicate DNS provider key %q", p.Key)
		}
		seen[key] = true
		if p.Host != "" && !validHost(p.Host) {
			return nil, fmt.Errorf("DNS provider %q has an invalid hostname", p.Key)
		}
		if len(p.StaticIPs) == 0 && p.Host == "" {
			return nil, fmt.Errorf("DNS provider %q needs a hostname or IP address", p.Key)
		}
		if len(p.StaticIPs) > 0 {
			ips, err := config.NormalizeDNS(p.StaticIPs)
			if err != nil {
				return nil, fmt.Errorf("DNS provider %q: %w", p.Key, err)
			}
			p.StaticIPs = ips
		}
		out = append(out, p)
	}
	return out, nil
}

// CatalogPath resolves the same file for validation, reading and saving.
// The bool reports whether built-in defaults are allowed if it is missing.
func CatalogPath(path string) (string, bool) {
	path = strings.TrimSpace(path)
	if path != "" && path != DefaultProvidersFile {
		return path, false
	}
	if _, err := os.Stat(DefaultProvidersFile); errors.Is(err, os.ErrNotExist) {
		if exe, err := os.Executable(); err == nil {
			candidate := filepath.Join(filepath.Dir(exe), DefaultProvidersFile)
			if _, err := os.Stat(candidate); !errors.Is(err, os.ErrNotExist) {
				return candidate, true
			}
		}
	}
	return DefaultProvidersFile, true
}

// LoadProvidersChecked falls back to the built-in catalog only when the default
// catalog is missing. A broken or explicitly selected file must not start a
// scan against a different set of providers.
func LoadProvidersChecked(path string) ([]ProviderSpec, error) {
	path, isDefault := CatalogPath(path)
	info, err := os.Stat(path)
	if err != nil {
		if isDefault && errors.Is(err, os.ErrNotExist) {
			return NormalizeProviders(DefaultProviders)
		}
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: expected a regular provider catalog", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxCatalogBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxCatalogBytes {
		return nil, fmt.Errorf("%s: provider catalog exceeds 1 MiB", path)
	}
	var list []ProviderSpec
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	out, err := NormalizeProviders(list)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return out, nil
}

// LoadProviders is retained for existing callers. Use LoadProvidersChecked to
// report errors instead of presenting an empty catalog.
func LoadProviders(path string) []ProviderSpec {
	list, err := LoadProvidersChecked(path)
	if err != nil {
		return []ProviderSpec{}
	}
	return list
}

const maxCatalogBytes = 1 << 20

func SaveProviders(path string, list []ProviderSpec) error {
	validated, err := NormalizeProviders(list)
	if err != nil {
		return err
	}
	path, _ = CatalogPath(path)
	data, err := json.MarshalIndent(validated, "", "  ")
	if err != nil {
		return err
	}
	if len(data)+1 > maxCatalogBytes {
		return fmt.Errorf("provider catalog exceeds 1 MiB")
	}
	return fileutil.WriteFile(path, append(data, '\n'), 0644)
}

func FindProvider(query string) (ProviderSpec, bool) {
	return FindProviderIn(LoadProviders(""), query)
}

// FindProviderIn prefers exact keys. A partial name is accepted only if it
// identifies exactly one service.
func FindProviderIn(list []ProviderSpec, query string) (ProviderSpec, bool) {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return ProviderSpec{}, false
	}
	for _, p := range list {
		if strings.EqualFold(p.Key, q) {
			return p, true
		}
	}
	var match ProviderSpec
	for _, exact := range []bool{true, false} {
		found := false
		for _, p := range list {
			if exact {
				if !strings.EqualFold(p.Label, q) && !strings.EqualFold(p.Host, q) {
					continue
				}
			} else if !strings.Contains(strings.ToLower(p.Key), q) && !strings.Contains(strings.ToLower(p.Label), q) {
				continue
			}
			if found {
				return ProviderSpec{}, false
			}
			match, found = p, true
		}
		if found {
			return match, true
		}
	}
	return ProviderSpec{}, false
}
