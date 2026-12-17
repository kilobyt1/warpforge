package warp

import (
	"context"
	"errors"
	"fmt"
	mrand "math/rand"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var warpPoolsV4 = []netip.Prefix{
	netip.MustParsePrefix("8.6.112.0/24"),
	netip.MustParsePrefix("8.34.70.0/24"),
	netip.MustParsePrefix("8.34.146.0/24"),
	netip.MustParsePrefix("8.35.211.0/24"),
	netip.MustParsePrefix("8.39.125.0/24"),
	netip.MustParsePrefix("8.39.204.0/24"),
	netip.MustParsePrefix("8.39.214.0/24"),
	netip.MustParsePrefix("8.47.69.0/24"),
	netip.MustParsePrefix("162.159.192.0/24"),
	netip.MustParsePrefix("162.159.195.0/24"),
	netip.MustParsePrefix("188.114.96.0/24"),
	netip.MustParsePrefix("188.114.97.0/24"),
	netip.MustParsePrefix("188.114.98.0/24"),
	netip.MustParsePrefix("188.114.99.0/24"),
}

var (
	PrimaryPorts  = []int{2408, 500, 1701, 4500}
	ExtendedPorts = []int{854, 894, 908, 945, 1074, 3476, 4198, 7156}
)

// EndpointResult describes a working Cloudflare WARP endpoint verified in memory.
type EndpointResult struct {
	Endpoint string
	Colo     string
	Loc      string
	ExitIP   string
	RTT      time.Duration
	Loss     float64
}

// ScanOptions controls how WARP endpoints are sampled and probed.
type ScanOptions struct {
	SamplePerPool int
	Workers       int
	MTU           int
	Timeout       time.Duration
	PingCount     int
	AllPorts      bool
	BypassMark    uint32
	ExtraTargets  []string
}

// ValidateScanOptions bounds resource use before allocating jobs or opening
// devices. Zero means "use the default" for the numeric fields.
func ValidateScanOptions(opts ScanOptions) error {
	if err := ValidateMTU(opts.MTU); err != nil {
		return err
	}
	switch {
	case opts.SamplePerPool < 0 || opts.SamplePerPool > 253:
		return errors.New("sample must be 1..253 or 0 for default")
	case opts.Workers < 0 || opts.Workers > 32:
		return errors.New("workers must be 1..32 or 0 for default")
	case opts.PingCount < 0 || opts.PingCount > 20:
		return errors.New("ping count must be 1..20 or 0 for default")
	case opts.Timeout < 0:
		return errors.New("negative endpoint timeout")
	case len(opts.ExtraTargets) > 256:
		return errors.New("at most 256 extra targets are allowed")
	}
	for i, raw := range opts.ExtraTargets {
		s := strings.TrimSpace(raw)
		if ip, err := netip.ParseAddr(s); err == nil && ip.Is4() && ip.IsGlobalUnicast() {
			continue
		}
		if err := ValidateEndpoint(s); err != nil {
			return fmt.Errorf("extra target %d: expected IPv4 or IPv4:port", i+1)
		}
	}
	return nil
}

type targetSpec struct {
	ip   string
	port int // 0 means try ports list
}

// ScanEndpoints scans Cloudflare WARP pools in parallel using isolated netstack tunnels.
func ScanEndpoints(ctx context.Context, acct Account, obf Obfuscation, opts ScanOptions, onFound func(EndpointResult)) ([]EndpointResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := ValidateScanOptions(opts); err != nil {
		return nil, err
	}
	if err := ValidateAccount(acct); err != nil {
		return nil, err
	}
	if err := ValidateObfuscation(obf); err != nil {
		return nil, err
	}
	if opts.SamplePerPool <= 0 {
		opts.SamplePerPool = 5
	}
	if opts.Workers <= 0 {
		opts.Workers = 16
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 3 * time.Second
	}
	if opts.PingCount <= 0 {
		opts.PingCount = 5
	}

	candidates := buildCandidates(opts.SamplePerPool, opts.ExtraTargets)
	ports := PrimaryPorts
	if opts.AllPorts {
		ports = append(append([]int{}, PrimaryPorts...), ExtendedPorts...)
	}

	jobs := make(chan targetSpec, len(candidates))
	for _, c := range candidates {
		jobs <- c
	}
	close(jobs)

	var (
		mu       sync.Mutex
		firstErr error
		results  []EndpointResult
		wg       sync.WaitGroup
	)
	recordError := func(err error) {
		mu.Lock()
		if firstErr == nil {
			firstErr = err
		}
		mu.Unlock()
	}

	cfPingDst := netip.MustParseAddr("1.1.1.1")

	for w := 0; w < opts.Workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ctx.Err() != nil {
				return
			}
			tun, err := OpenTunnelWithMTU(acct, obf, opts.BypassMark, nil, opts.MTU)
			if err != nil {
				recordError(fmt.Errorf("open WARP test tunnel: %w", err))
				return
			}
			defer tun.Close()

			for target := range jobs {
				if ctx.Err() != nil {
					return
				}
				tryPorts := ports
				if target.port > 0 {
					tryPorts = []int{target.port}
				}
				for _, port := range tryPorts {
					if ctx.Err() != nil {
						return
					}
					ep := net.JoinHostPort(target.ip, strconv.Itoa(port))
					if err := tun.setEndpointAndWait(ctx, ep, opts.Timeout); err != nil {
						if !errors.Is(err, ErrHandshakeTimeout) {
							recordError(err)
							return
						}
						continue
					}
					meta, traceRTT, err := tun.FetchTrace(ctx, opts.Timeout)
					if err != nil {
						recordError(fmt.Errorf("Cloudflare trace: %w", err))
						continue
					}
					rtt, loss := tun.pingInside(ctx, cfPingDst, opts.PingCount, opts.Timeout)
					if ctx.Err() != nil {
						return
					}
					if rtt == 0 {
						rtt = traceRTT
					}
					if loss >= 1.0 {
						recordError(errors.New("handshake and trace succeeded but no ICMP replies were received"))
						continue
					}
					res := EndpointResult{
						Endpoint: ep,
						Colo:     meta.Colo,
						Loc:      meta.Loc,
						ExitIP:   meta.ExitIP,
						RTT:      rtt,
						Loss:     loss,
					}
					mu.Lock()
					results = append(results, res)
					mu.Unlock()
					if onFound != nil {
						onFound(res)
					}
					break
				}
			}
		}()
	}

	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	sort.Slice(results, func(i, j int) bool {
		if results[i].Loss != results[j].Loss {
			return results[i].Loss < results[j].Loss
		}
		return results[i].RTT < results[j].RTT
	})

	if len(results) == 0 {
		if firstErr != nil {
			return nil, fmt.Errorf("no usable WARP endpoints: %w", firstErr)
		}
		return nil, fmt.Errorf("no working WARP endpoints found (tried %d IPs)", len(candidates))
	}
	return results, nil
}

func buildCandidates(perPool int, extra []string) []targetSpec {
	seen := make(map[string]struct{})
	var out []targetSpec
	add := func(ip string, port int) {
		key := fmt.Sprintf("%s:%d", ip, port)
		if _, ok := seen[key]; !ok {
			seen[key] = struct{}{}
			out = append(out, targetSpec{ip: ip, port: port})
		}
	}

	for _, e := range extra {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		if host, portStr, err := net.SplitHostPort(e); err == nil {
			if p, perr := strconv.Atoi(portStr); perr == nil {
				add(host, p)
				continue
			}
		}
		add(e, 0)
	}

	for _, p := range warpPoolsV4 {
		base := p.Addr().As4()
		used := make(map[byte]struct{})
		for i := 0; i < perPool; i++ {
			var host byte
			for attempt := 0; attempt < 10; attempt++ {
				host = byte(1 + mrand.Intn(253))
				if _, dup := used[host]; !dup {
					used[host] = struct{}{}
					break
				}
			}
			addr := netip.AddrFrom4([4]byte{base[0], base[1], base[2], host})
			add(addr.String(), 0)
		}
	}
	return out
}
