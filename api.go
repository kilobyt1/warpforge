package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"warpforge/internal/config"
	"warpforge/internal/dns"
	"warpforge/internal/fileutil"
	"warpforge/internal/warp"
)

type apiError struct {
	Error string `json:"error"`
}

func runAPI(ctx context.Context, args []string) int {
	if len(args) == 0 {
		writeJSON(apiError{Error: "missing api subcommand (env|route|register|preset|scan-endpoints|scan-dns|smoke|render|save-preview)"})
		return 1
	}

	readBody := func() ([]byte, error) {
		return io.ReadAll(os.Stdin)
	}

	switch args[0] {
	case "env":
		providers, err := dns.LoadProvidersChecked("")
		if err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		if providers == nil {
			providers = make([]dns.ProviderSpec, 0)
		}
		writeJSON(map[string]any{
			"active_vpn":      nonNilStrings(detectActiveVPNInterfaces()),
			"can_bypass_mark": warp.CanSetMark(),
			"providers":       providers,
		})
		return 0

	case "route":
		raw, err := readBody()
		if err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		var req struct {
			BypassMark string `json:"bypass_mark"`
		}
		if len(raw) > 0 {
			_ = json.Unmarshal(raw, &req)
		}
		mark, err := parseMarkChecked(req.BypassMark)
		if err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		meta, err := warp.CurrentTrace(ctx, mark)
		if err != nil {
			writeJSON(map[string]any{
				"available": false,
				"loc":       "",
				"colo":      "",
				"warp":      "unknown",
				"trace_ms":  0,
			})
			return 0
		}
		writeJSON(map[string]any{
			"available": true,
			"loc":       meta.Loc,
			"colo":      meta.Colo,
			"warp":      meta.Warp,
			"trace_ms":  meta.TraceMS,
		})
		return 0

	case "save-providers":
		raw, err := readBody()
		if err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		var req struct {
			Path      string             `json:"path"`
			Providers []dns.ProviderSpec `json:"providers"`
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		if err := dns.SaveProviders(req.Path, req.Providers); err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		writeJSON(map[string]any{"saved": len(req.Providers)})
		return 0

	case "register":
		raw, err := readBody()
		if err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		var req struct {
			AccountPath string `json:"account_path"`
			Fresh       bool   `json:"fresh"`
			Reuse       bool   `json:"reuse"`
			Rotate      bool   `json:"rotate"`
			Proxy       string `json:"proxy"`
			BypassMark  string `json:"bypass_mark"`
		}
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &req); err != nil {
				writeJSON(apiError{Error: err.Error()})
				return 1
			}
		}
		if req.Reuse && !req.Fresh && !req.Rotate && req.AccountPath != "" {
			acct, err := warp.LoadAccount(req.AccountPath)
			if err == nil {
				writeJSON(acct)
				return 0
			}
			if !os.IsNotExist(err) {
				writeJSON(apiError{Error: err.Error()})
				return 1
			}
		}
		mark, err := parseMarkChecked(req.BypassMark)
		if err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		client, err := warp.NewDirectHTTPClient(req.Proxy, mark, 15*time.Second)
		if err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		var acct warp.Account
		if req.Rotate {
			acct, err = warp.RotateOrRegister(ctx, client, req.AccountPath, req.Fresh)
		} else {
			acct, err = warp.LoadOrRegister(ctx, client, req.AccountPath, req.Fresh)
		}
		if err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		writeJSON(acct)
		return 0

	case "preset":
		raw, err := readBody()
		if err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		var req struct {
			Version        string `json:"version"`
			I1Profile      string `json:"i1_profile"`
			I1Input        string `json:"i1_input"`
			RandomizeAWG30 bool   `json:"randomize_awg30"`
		}
		if len(raw) > 0 {
			_ = json.Unmarshal(raw, &req)
		}
		obf, err := warp.PresetObfuscationWithInput(req.Version, req.I1Profile, req.I1Input, req.RandomizeAWG30)
		if err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		writeJSON(obf)
		return 0

	case "scan-endpoints":
		raw, err := readBody()
		if err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		var req struct {
			Account      warp.Account     `json:"account"`
			Obfuscation  warp.Obfuscation `json:"obfuscation"`
			Sample       int              `json:"sample"`
			Workers      int              `json:"workers"`
			AllPorts     bool             `json:"all_ports"`
			ExtraTargets []string         `json:"extra_targets"`
			BypassMark   string           `json:"bypass_mark"`
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		mark, err := parseMarkChecked(req.BypassMark)
		if err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		res, err := warp.ScanEndpoints(ctx, req.Account, req.Obfuscation, warp.ScanOptions{
			SamplePerPool: req.Sample,
			Workers:       req.Workers,
			Timeout:       3 * time.Second,
			PingCount:     4,
			AllPorts:      req.AllPorts,
			BypassMark:    mark,
			ExtraTargets:  req.ExtraTargets,
		}, nil)
		if err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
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
		writeJSON(map[string]any{"endpoints": out})
		return 0

	case "scan-dns":
		raw, err := readBody()
		if err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		var req struct {
			Account       warp.Account       `json:"account"`
			Obfuscation   warp.Obfuscation   `json:"obfuscation"`
			Endpoint      string             `json:"endpoint"`
			ServiceKeys   []string           `json:"service_keys"`
			Providers     []dns.ProviderSpec `json:"providers"`
			Probes        int                `json:"probes"`
			CompareDirect bool               `json:"compare_direct"`
			ScanIPv6      bool               `json:"scan_ipv6"`
			BypassMark    string             `json:"bypass_mark"`
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		mark, err := parseMarkChecked(req.BypassMark)
		if err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		catalog := req.Providers
		if len(catalog) == 0 {
			catalog, err = dns.LoadProvidersChecked("")
			if err != nil {
				writeJSON(apiError{Error: err.Error()})
				return 1
			}
		}
		var providers []dns.ProviderSpec
		if len(req.ServiceKeys) > 0 {
			for _, k := range req.ServiceKeys {
				if strings.EqualFold(k, "all") {
					providers = nil
					break
				}
				found := false
				for _, p := range catalog {
					if strings.EqualFold(p.Key, k) {
						providers = append(providers, p)
						found = true
						break
					}
				}
				if !found {
					writeJSON(apiError{Error: "unknown DNS service: " + k})
					return 1
				}
			}
		}
		if len(providers) == 0 {
			providers = catalog
		}

		var tun *warp.Tunnel
		if strings.TrimSpace(req.Endpoint) != "" {
			tun, err = warp.ConnectTunnel(ctx, req.Account, req.Obfuscation, req.Endpoint, mark, nil, warp.TunnelMTU)
			if err != nil {
				writeJSON(apiError{Error: err.Error()})
				return 1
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
			ScanIPv6:        req.ScanIPv6,
			CustomProviders: providers,
		})
		if err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		services := dns.AggregateByService(providers, nodes)
		type svcJSON struct {
			Key          string   `json:"key"`
			Label        string   `json:"label"`
			Category     string   `json:"category"`
			HealthyIPs   []string `json:"healthy_ips"`
			DeadIPs      []string `json:"dead_ips"`
			HealthyV6IPs []string `json:"healthy_v6_ips"`
			DeadV6IPs    []string `json:"dead_v6_ips"`
			TotalNodes   int      `json:"total_nodes"`
			WebMs        int64    `json:"web_ms"`
			HTTPSMs      int64    `json:"https_ms"`
			StabOK       int      `json:"stab_ok"`
			StabTotal    int      `json:"stab_total"`
			Exit         string   `json:"exit"`
			V6HTTPSMs    int64    `json:"v6_https_ms"`
			V6StabOK     int      `json:"v6_stab_ok"`
			V6StabTotal  int      `json:"v6_stab_total"`
			V6Exit       string   `json:"v6_exit"`
			Tags         []string `json:"tags"`
		}
		out := make([]svcJSON, 0, len(services))
		for _, s := range services {
			out = append(out, svcJSON{
				Key:          s.Key,
				Label:        s.Label,
				Category:     string(s.Category),
				HealthyIPs:   nonNilStrings(s.HealthyIPs),
				DeadIPs:      nonNilStrings(s.DeadIPs),
				HealthyV6IPs: nonNilStrings(s.HealthyV6IPs),
				DeadV6IPs:    nonNilStrings(s.DeadV6IPs),
				TotalNodes:   len(s.HealthyIPs) + len(s.DeadIPs) + len(s.HealthyV6IPs) + len(s.DeadV6IPs),
				WebMs:        s.AvgWebLatency.Milliseconds(),
				HTTPSMs:      s.AvgHTTPSLatency.Milliseconds(),
				StabOK:       s.StabilityOK,
				StabTotal:    s.StabilityTotal,
				Exit:         s.ExitSummary,
				V6HTTPSMs:    s.AvgHTTPSLatencyV6.Milliseconds(),
				V6StabOK:     s.StabilityOKV6,
				V6StabTotal:  s.StabilityTotalV6,
				V6Exit:       s.ExitSummaryV6,
				Tags:         nonNilStrings(s.Tags),
			})
		}
		writeJSON(map[string]any{"services": out})
		return 0

	case "smoke":
		raw, err := readBody()
		if err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		var req struct {
			Account     warp.Account     `json:"account"`
			Obfuscation warp.Obfuscation `json:"obfuscation"`
			config.RenderOptions
			ScanIPv6   bool   `json:"scan_ipv6"`
			BypassMark string `json:"bypass_mark"`
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		mark, err := parseMarkChecked(req.BypassMark)
		if err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		meta, checks, err := config.SmokeProfile(ctx, req.Account, req.Obfuscation, req.RenderOptions, mark, req.ScanIPv6)
		if err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		writeJSON(map[string]any{
			"meta": map[string]any{
				"exit_ip":    meta.ExitIP,
				"colo":       meta.Colo,
				"loc":        meta.Loc,
				"warp":       meta.Warp,
				"trace_ms":   meta.TraceMS,
				"connect_ms": meta.ConnectMS,
			},
			"checks": checks,
		})
		return 0

	case "render":
		raw, err := readBody()
		if err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		var req struct {
			Account     warp.Account         `json:"account"`
			Obfuscation warp.Obfuscation     `json:"obfuscation"`
			Options     config.RenderOptions `json:"options"`
			AccountPath string               `json:"account_path"`
			OutPath     string               `json:"out_path"`
			Overwrite   bool                 `json:"overwrite"`
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		if err := req.Options.Validate(req.Account, req.Obfuscation); err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		text := config.RenderAmneziaWG(req.Account, req.Obfuscation, req.Options)
		savedPath := ""
		if strings.TrimSpace(req.OutPath) != "" {
			savedPath, err = fileutil.SaveConfig(req.OutPath, req.AccountPath, req.Overwrite, []byte(text))
			if err != nil {
				writeJSON(apiError{Error: err.Error()})
				return 1
			}
		}
		writeJSON(map[string]string{"conf": text, "saved_path": savedPath})
		return 0

	case "save-preview":
		raw, err := readBody()
		if err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		var req struct {
			OutPath     string `json:"out_path"`
			Text        string `json:"text"`
			AccountPath string `json:"account_path"`
			Overwrite   bool   `json:"overwrite"`
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		if strings.TrimSpace(req.Text) == "" {
			writeJSON(apiError{Error: "preview text is empty"})
			return 1
		}
		savedPath, err := fileutil.SaveConfig(req.OutPath, req.AccountPath, req.Overwrite, []byte(req.Text))
		if err != nil {
			writeJSON(apiError{Error: err.Error()})
			return 1
		}
		writeJSON(map[string]string{"conf": req.Text, "saved_path": savedPath})
		return 0

	default:
		writeJSON(apiError{Error: fmt.Sprintf("unknown api command %q", args[0])})
		return 1
	}
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return make([]string, 0)
	}
	return in
}

func writeJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}
