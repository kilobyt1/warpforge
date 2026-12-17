package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"time"

	"warpforge/internal/config"
	"warpforge/internal/warp"
)

// Never expose the user's IP in the quick summary. The full in-tunnel IP
// remains available in the existing detailed JSON smoke response.
type routeInfo struct {
	Endpoint  string `json:"endpoint,omitempty"`
	Available bool   `json:"available"`
	Loc       string `json:"loc"`
	Colo      string `json:"colo"`
	Warp      string `json:"warp"`
	TraceMS   int64  `json:"trace_ms"`
}

func checkModeFlags(flags *flag.FlagSet, allowed ...string) error {
	var err error
	flags.Visit(func(f *flag.Flag) {
		if err == nil && !slices.Contains(allowed, f.Name) {
			err = fmt.Errorf("--%s: %s --%s", allowed[0], tr("несовместимо с", "cannot be combined with"), f.Name)
		}
	})
	return err
}

// Resolve a single service name using the current system resolver. Never
// substitute an unrelated IP, scan a range or modify the system resolver.
func consumerEndpoint(answers []netip.Addr) (string, error) {
	consumer := netip.MustParsePrefix("162.159.192.0/24")
	for _, ip := range answers {
		if ip.Is4() && consumer.Contains(ip) {
			last := ip.As4()[3]
			if last != 0 && last != 255 {
				return netip.AddrPortFrom(ip, 2408).String(), nil
			}
		}
	}
	return "", errors.New(tr("DNS не вернул ожидаемый адрес WARP. Укажите проверенный сервер вручную.", "DNS did not return an expected WARP address. Enter a known endpoint manually."))
}

type endpointLookup func(context.Context, string, string) ([]netip.Addr, error)

func currentRoute(ctx context.Context, auto bool) (routeInfo, error) {
	return inspectRoute(ctx, auto, net.DefaultResolver.LookupNetIP, warp.CurrentTrace)
}

func inspectRoute(ctx context.Context, auto bool, lookup endpointLookup, trace func(context.Context) (warp.TraceMeta, error)) (routeInfo, error) {
	var route routeInfo
	if err := ctx.Err(); err != nil {
		return route, err
	}
	if auto {
		dnsCtx, stop := context.WithTimeout(ctx, 4*time.Second)
		ips, err := lookup(dnsCtx, "ip4", "engage.cloudflareclient.com")
		stop()
		if ctx.Err() != nil {
			return route, ctx.Err()
		}
		if err != nil {
			return route, errors.New(tr("Не удалось получить адрес стандартного сервера WARP через текущий DNS. Проверьте сеть или введите адрес вручную.", "Cannot resolve the default WARP server via the current DNS. Check the connection or specify an endpoint."))
		}
		route.Endpoint, err = consumerEndpoint(ips)
		if err != nil {
			return route, err
		}
	}
	meta, err := trace(ctx)
	if ctx.Err() != nil {
		return route, ctx.Err()
	}
	// Where the current route blocks Cloudflare Trace, we can still check
	// the actual WARP connection. Never interpret a missing result as off.
	if err == nil {
		route.Available = true
		route.Loc, route.Colo, route.Warp, route.TraceMS = meta.Loc, meta.Colo, meta.Warp, meta.TraceMS
	}
	return route, nil
}

func printRoute(out io.Writer, r routeInfo) error {
	if !r.Available {
		return errors.New(tr("Cloudflare Trace недоступен через текущую сеть", "Cloudflare Trace unavailable over the current network"))
	}
	fmt.Fprintf(out, "%s  ·  %s / %s  ·  WARP=%s  ·  %d ms\n", tr("Текущая сеть", "Current network"), r.Loc, r.Colo, r.Warp, r.TraceMS)
	return nil
}

func checkConnection(ctx context.Context, reg registerOptions, opts config.RenderOptions, obf warp.Obfuscation, out io.Writer) error {
	route, err := currentRoute(ctx, opts.Endpoint == "")
	if err != nil {
		return err
	}
	if err := printRoute(out, route); err != nil {
		fmt.Fprintln(out, err)
	}
	if opts.Endpoint == "" {
		opts.Endpoint = route.Endpoint
	}
	if err := config.ValidateOptions(opts); err != nil {
		return err
	}
	acct, err := reg.account(ctx, 0)
	if err != nil {
		return err
	}
	acct, err = tunnelAccount(acct, &opts.IPv6, opts.MTU)
	if err != nil {
		return err
	}
	meta, checks, err := config.RunSmokeTest(ctx, acct, obf, opts.Endpoint, opts.DNS, opts.MTU, 0)
	if err != nil {
		return err
	}
	return printConnection(out, obf.Version, meta, checks)
}

func printConnection(out io.Writer, version string, meta warp.TraceMeta, checks []config.SmokeResult) error {
	fmt.Fprintf(out, "AWG %s  ·  %s / %s  ·  WARP=%s  ·  %s %d ms  ·  Trace %d ms\n", version, meta.Loc, meta.Colo, meta.Warp, tr("подключение", "connection"), meta.ConnectMS, meta.TraceMS)
	for _, c := range checks {
		fmt.Fprintf(out, "  %-16s  %s", c.Target, c.Status)
		if c.Code > 0 {
			fmt.Fprintf(out, "  HTTP %d", c.Code)
		}
		fmt.Fprintf(out, "  DNS %d ms", c.DNSMS)
		if c.DNSServer > 1 {
			fmt.Fprintf(out, "  %s #%d", tr("резервный DNS", "fallback DNS"), c.DNSServer)
		}
		if c.RTTMs > 0 {
			fmt.Fprintf(out, "  HTTPS %d ms", c.RTTMs)
		}
		fmt.Fprintln(out)
	}
	fmt.Fprintln(out, tr("Страна указана по Cloudflare. Анонимный ответ 401 от Antigravity не подтверждает доступ к модели.", "Country reported by Cloudflare. An anonymous 401 from Antigravity does not prove model access."))
	if !meta.Active() {
		return errors.New(tr("Cloudflare не подтвердил активный WARP", "Cloudflare did not confirm active WARP"))
	}
	if !checksPassed(checks) {
		return errors.New(tr("WARP активен, часть проверок не прошла", "WARP is active, some checks failed"))
	}
	return nil
}
