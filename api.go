package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"warpforge/internal/config"
	"warpforge/internal/dns"
	"warpforge/internal/warp"
)

type apiError struct {
	Error string `json:"error"`
}

// DNSNode contains measurements for the resolver only. direct_ok is absent
// unless the user requested a separate check on the current system route.
type dnsNode struct {
	IP       string `json:"ip"`
	OK       int    `json:"ok"`
	Total    int    `json:"total"`
	MedianMS int64  `json:"median_ms"`
	DirectOK *bool  `json:"direct_ok,omitempty"`
	DirectMS int64  `json:"direct_ms,omitempty"`
}

func dnsNodeResults(nodes []dns.ProbeResult) []dnsNode {
	out := make([]dnsNode, 0, len(nodes))
	seen := make(map[string]bool)
	for _, n := range nodes {
		if n.IP == "" || n.IP == "-" || seen[n.IP] {
			continue
		}
		seen[n.IP] = true
		row := dnsNode{IP: n.IP, OK: n.DNSOK, Total: n.DNSTotal, MedianMS: n.WebLatency.Milliseconds()}
		if n.DirectTested {
			row.DirectOK = new(n.ReachableDirect)
			row.DirectMS = n.DirectLatency.Milliseconds()
		}
		out = append(out, row)
	}
	return out
}

const apiBodyLimit = 1 << 20

func decodeRequest(input io.Reader, dst any) error {
	data, err := io.ReadAll(io.LimitReader(input, apiBodyLimit+1))
	if err != nil {
		return err
	}
	if len(data) > apiBodyLimit {
		return errors.New("JSON request exceeds 1 MiB")
	}
	if !utf8.Valid(data) {
		return errors.New("expected UTF-8 input")
	}
	data = bytes.TrimSpace(data)
	if len(data) == 0 || data[0] != '{' {
		return errors.New("expected a JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		// JSON diagnostics may quote unknown keys or values from a config.
		return fmt.Errorf("invalid or unexpected JSON field near byte %d", dec.InputOffset())
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return errors.New("expected exactly one JSON object")
	}
	return nil
}

func runAPI(ctx context.Context, args []string) int {
	// The CLI owns stdin. An interrupted writer may keep a pipe open indefinitely.
	stop := context.AfterFunc(ctx, func() { _ = os.Stdin.Close() })
	defer stop()
	return serveAPI(ctx, args, os.Stdin, os.Stdout)
}

func serveAPI(ctx context.Context, args []string, in io.Reader, out io.Writer) int {
	value, err := dispatch(ctx, args, in)
	if err != nil {
		value = apiError{Error: err.Error()}
	}
	if encodeErr := json.NewEncoder(out).Encode(value); encodeErr != nil {
		return 1
	}
	if err != nil {
		return 1
	}
	return 0
}

func dispatch(ctx context.Context, args []string, in io.Reader) (any, error) {
	if len(args) != 1 {
		return nil, errors.New("expected one api subcommand: env | route | diagnose | save-providers | register | preset | scan-endpoints | scan-dns | smoke | render | save-preview")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	switch args[0] {
	case "env":
		providers, err := dns.LoadProvidersChecked("")
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"active_vpn":      nonNilStrings(detectActiveVPNInterfaces()),
			"can_bypass_mark": warp.CanSetMark(),
			"providers":       providers,
		}, nil

	case "route":
		var req struct {
			ResolveEndpoint bool `json:"resolve_endpoint"`
		}
		if err := decodeRequest(in, &req); err != nil {
			return nil, err
		}
		return currentRoute(ctx, req.ResolveEndpoint)

	case "diagnose":
		var req struct {
			Path string `json:"path"`
		}
		if err := decodeRequest(in, &req); err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		result, err := inspectLog(req.Path)
		if err != nil {
			return nil, err
		}
		var report bytes.Buffer
		result.print(&report)
		return map[string]string{"report": report.String()}, nil

	case "save-providers":
		var req struct {
			Path      string             `json:"path"`
			Providers []dns.ProviderSpec `json:"providers"`
		}
		if err := decodeRequest(in, &req); err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		req.Path, _ = dns.CatalogPath(req.Path)
		if sameFile(req.Path, "warp-account.json") {
			return nil, errors.New("DNS catalog points to account cache")
		}
		if _, err := dns.LoadProvidersChecked(req.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("cannot replace an invalid DNS catalog or unrelated file: %w", err)
		}
		if err := dns.SaveProviders(req.Path, req.Providers); err != nil {
			return nil, err
		}
		return map[string]any{"saved": len(req.Providers)}, nil

	case "register":
		var req registerOptions
		if err := decodeRequest(in, &req); err != nil {
			return nil, err
		}
		mark, err := parseMarkChecked(req.BypassMark)
		if err != nil {
			return nil, err
		}
		return req.account(ctx, mark)
	case "preset":
		var req struct {
			Version        string `json:"version"`
			I1Profile      string `json:"i1_profile"`
			I1Input        string `json:"i1_input"`
			RandomizeAWG30 bool   `json:"randomize_awg30"`
		}
		if err := decodeRequest(in, &req); err != nil {
			return nil, err
		}
		obf, err := warp.PresetObfuscationWithInput(req.Version, req.I1Profile, req.I1Input, req.RandomizeAWG30)
		if err != nil {
			return nil, err
		}
		if err := warp.ValidateObfuscation(obf); err != nil {
			return nil, err
		}
		return obf, nil

	case "scan-endpoints":
		var req struct {
			Account      warp.Account     `json:"account"`
			Obfuscation  warp.Obfuscation `json:"obfuscation"`
			MTU          int              `json:"mtu"`
			IPv6         *bool            `json:"ipv6"`
			Sample       int              `json:"sample"`
			Workers      int              `json:"workers"`
			AllPorts     bool             `json:"all_ports"`
			ExtraTargets []string         `json:"extra_targets"`
			BypassMark   string           `json:"bypass_mark"`
		}
		if err := decodeRequest(in, &req); err != nil {
			return nil, err
		}
		mark, err := parseMarkChecked(req.BypassMark)
		if err != nil {
			return nil, err
		}
		req.Account, err = tunnelAccount(req.Account, req.IPv6, req.MTU)
		if err != nil {
			return nil, err
		}
		res, err := warp.ScanEndpoints(ctx, req.Account, req.Obfuscation, warp.ScanOptions{
			MTU:           req.MTU,
			SamplePerPool: req.Sample,
			Workers:       req.Workers,
			Timeout:       3 * time.Second,
			PingCount:     4,
			AllPorts:      req.AllPorts,
			BypassMark:    mark,
			ExtraTargets:  req.ExtraTargets,
		}, nil)
		if err != nil {
			return nil, err
		}
		type epJSON struct {
			Endpoint string  `json:"endpoint"`
			Colo     string  `json:"colo"`
			Loc      string  `json:"loc"`
			ExitIP   string  `json:"exit_ip"`
			RTTMs    int64   `json:"rtt_ms"`
			Loss     float64 `json:"loss"`
		}
		out := make([]epJSON, 0, len(res))
		for _, r := range res {
			out = append(out, epJSON{
				Endpoint: r.Endpoint,
				Colo:     r.Colo,
				Loc:      r.Loc,
				ExitIP:   r.ExitIP,
				RTTMs:    r.RTT.Milliseconds(),
				Loss:     r.Loss,
			})
		}
		return map[string]any{"endpoints": out}, nil

	case "scan-dns":
		var req struct {
			Account       warp.Account       `json:"account"`
			Obfuscation   warp.Obfuscation   `json:"obfuscation"`
			Endpoint      string             `json:"endpoint"`
			ServiceKeys   []string           `json:"service_keys"`
			Providers     []dns.ProviderSpec `json:"providers"`
			MTU           int                `json:"mtu"`
			IPv6          *bool              `json:"ipv6"`
			Probes        int                `json:"probes"`
			CompareDirect bool               `json:"compare_direct"`
			BypassMark    string             `json:"bypass_mark"`
		}
		if err := decodeRequest(in, &req); err != nil {
			return nil, err
		}
		mark, err := parseMarkChecked(req.BypassMark)
		if err != nil {
			return nil, err
		}
		if req.Probes < 0 || req.Probes > 10 {
			return nil, errors.New("probes must be in 1..10, or 0 for default")
		}
		if err := warp.ValidateMTU(req.MTU); err != nil {
			return nil, err
		}
		var catalog []dns.ProviderSpec
		if req.Providers == nil {
			catalog, err = dns.LoadProvidersChecked("")
		} else {
			catalog, err = dns.NormalizeProviders(req.Providers)
		}
		if err != nil {
			return nil, err
		}
		providers, err := selectProviders(catalog, req.ServiceKeys)
		if err != nil {
			return nil, err
		}
		var tun *warp.Tunnel
		if req.Endpoint != "" {
			req.Account, err = tunnelAccount(req.Account, req.IPv6, req.MTU)
			if err != nil {
				return nil, err
			}
			tun, err = warp.ConnectTunnel(ctx, req.Account, req.Obfuscation, req.Endpoint, mark, nil, req.MTU)
			if err != nil {
				return nil, err
			}
			defer tun.Close()
		}

		nodes, err := dns.ScanProviders(ctx, dns.ScanOptions{
			Probes:          req.Probes,
			Timeout:         3 * time.Second,
			Workers:         8,
			Tunnel:          tun,
			DirectBypassMk:  mark,
			CompareDirect:   req.CompareDirect,
			CustomProviders: providers,
		})
		if err != nil {
			return nil, err
		}
		services := dns.AggregateByService(providers, nodes)
		type svcJSON struct {
			Nodes       []dnsNode `json:"nodes"`
			Key         string    `json:"key"`
			Label       string    `json:"label"`
			Category    string    `json:"category"`
			HealthyIPs  []string  `json:"healthy_ips"`
			DeadIPs     []string  `json:"dead_ips"`
			TotalNodes  int       `json:"total_nodes"`
			WebMs       int64     `json:"web_ms"`
			DNSOK       int       `json:"dns_ok"`
			DNSTotal    int       `json:"dns_total"`
			HTTPSMs     int64     `json:"https_ms"`
			StabOK      int       `json:"stab_ok"`
			StabReached int       `json:"stab_reached"`
			StabTotal   int       `json:"stab_total"`
			Exit        string    `json:"exit"`
			Tags        []string  `json:"tags"`
		}
		out := make([]svcJSON, 0, len(services))
		for _, s := range services {
			out = append(out, svcJSON{
				Nodes:       dnsNodeResults(s.Nodes),
				Key:         s.Key,
				Label:       s.Label,
				Category:    string(s.Category),
				HealthyIPs:  nonNilStrings(s.HealthyIPs),
				DeadIPs:     nonNilStrings(s.DeadIPs),
				TotalNodes:  len(s.HealthyIPs) + len(s.DeadIPs),
				WebMs:       s.AvgWebLatency.Milliseconds(),
				DNSOK:       s.DNSOK,
				DNSTotal:    s.DNSTotal,
				HTTPSMs:     s.AvgHTTPSLatency.Milliseconds(),
				StabOK:      s.StabilityOK,
				StabReached: s.StabilityReached,
				StabTotal:   s.StabilityTotal,
				Exit:        s.ExitSummary,
				Tags:        nonNilStrings(s.Tags),
			})
		}
		return map[string]any{"services": out}, nil

	case "smoke":
		var req struct {
			Account     warp.Account     `json:"account"`
			Obfuscation warp.Obfuscation `json:"obfuscation"`
			Endpoint    string           `json:"endpoint"`
			DNS         []string         `json:"dns"`
			MTU         int              `json:"mtu"`
			IPv6        *bool            `json:"ipv6"`
			BypassMark  string           `json:"bypass_mark"`
		}
		if err := decodeRequest(in, &req); err != nil {
			return nil, err
		}
		mark, err := parseMarkChecked(req.BypassMark)
		if err != nil {
			return nil, err
		}
		req.Account, err = tunnelAccount(req.Account, req.IPv6, req.MTU)
		if err != nil {
			return nil, err
		}
		meta, checks, err := config.RunSmokeTest(ctx, req.Account, req.Obfuscation, req.Endpoint, req.DNS, req.MTU, mark)
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"meta": map[string]any{
				"exit_ip":    meta.ExitIP,
				"colo":       meta.Colo,
				"loc":        meta.Loc,
				"warp":       meta.Warp,
				"trace_ms":   meta.TraceMS,
				"connect_ms": meta.ConnectMS,
			},
			"checks": checks,
		}, nil

	case "save-preview":
		// Editing is offline. Never register or echo the edited private key.
		var req struct {
			Path          string `json:"path"`
			AccountPath   string `json:"account_path"`
			ProvidersPath string `json:"providers_path"`
			Overwrite     bool   `json:"overwrite"`
			Conf          string `json:"conf"`
		}
		if err := decodeRequest(in, &req); err != nil {
			return nil, err
		}
		if err := config.ValidatePreview(req.Conf); err != nil {
			return nil, err
		}
		path := strings.TrimSpace(req.Path)
		if err := checkOutputs(path, strings.TrimSpace(req.AccountPath), req.ProvidersPath, req.Overwrite); err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := saveConfig(path, req.Conf, req.Overwrite); err != nil {
			return nil, err
		}
		return map[string]bool{"ok": true}, nil

	case "render":
		var req struct {
			Account     warp.Account         `json:"account"`
			Obfuscation warp.Obfuscation     `json:"obfuscation"`
			Options     config.RenderOptions `json:"options"`
			AccountPath string               `json:"account_path"`
			Overwrite   bool                 `json:"overwrite"`
			OutPath     string               `json:"out_path"`
		}
		if err := decodeRequest(in, &req); err != nil {
			return nil, err
		}
		text, err := config.RenderValidated(req.Account, req.Obfuscation, req.Options)
		if err != nil {
			return nil, err
		}
		if req.OutPath != "" {
			if err := checkOutputs(req.OutPath, req.AccountPath, dns.DefaultProvidersFile, req.Overwrite); err != nil {
				return nil, err
			}
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if err := saveConfig(req.OutPath, text, req.Overwrite); err != nil {
				return nil, err
			}
		}
		return map[string]string{"conf": text}, nil

	default:
		return nil, fmt.Errorf("unknown api command %q", args[0])
	}
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return make([]string, 0)
	}
	return in
}
