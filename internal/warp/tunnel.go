package warp

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

const (
	TunnelMTU               = 1280
	KeepaliveSec            = 25
	DefaultHandshakeTimeout = 7 * time.Second
	handshakeKey            = "last_handshake_time_sec="
	handshakeStart          = 20 * time.Millisecond
	handshakeMax            = 250 * time.Millisecond
)

// ErrHandshakeTimeout indicates the remote WARP endpoint did not complete WireGuard/AWG handshake in time.
var ErrHandshakeTimeout = errors.New("handshake timed out")

// TraceMeta holds Cloudflare WARP edge metadata retrieved from cdn-cgi/trace.
type TraceMeta struct {
	ExitIP    string
	Colo      string
	Loc       string
	Warp      string
	TraceMS   int64
	ConnectMS int64
}

// Active reports whether Cloudflare explicitly confirmed WARP traffic (on or plus).
func (meta TraceMeta) Active() bool {
	return meta.Warp == "on" || meta.Warp == "plus"
}

func noRedirect(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

// Tunnel wraps an in-memory AmneziaWG userspace device + gVisor netstack.
type Tunnel struct {
	dev     *device.Device
	tnet    *netstack.Net
	acct    Account
	obf     Obfuscation
	client  *http.Client
	dnsUsed []netip.Addr
}

func b64ToHex(b64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", err
	}
	if len(raw) != 32 {
		return "", errors.New("expected a 32-byte key")
	}
	return hex.EncodeToString(raw), nil
}

// OpenTunnel starts an isolated userspace AmneziaWG tunnel in memory (no OS interface created).
func OpenTunnel(acct Account, obf Obfuscation, bypassMark uint32, dnsAddrs []netip.Addr) (*Tunnel, error) {
	return OpenTunnelWithMTU(acct, obf, bypassMark, dnsAddrs, TunnelMTU)
}

// OpenTunnelWithMTU starts an isolated userspace AmneziaWG tunnel with custom MTU.
func OpenTunnelWithMTU(acct Account, obf Obfuscation, bypassMark uint32, dnsAddrs []netip.Addr, mtu int) (*Tunnel, error) {
	if mtu <= 0 {
		mtu = TunnelMTU
	}
	v4, err := netip.ParseAddr(strings.Split(acct.IPv4, "/")[0])
	if err != nil {
		return nil, fmt.Errorf("invalid account ipv4 %q: %w", acct.IPv4, err)
	}
	locals := []netip.Addr{v4}
	if acct.IPv6 != "" {
		if v6, err := netip.ParseAddr(strings.Split(acct.IPv6, "/")[0]); err == nil {
			locals = append(locals, v6)
		}
	}
	if len(dnsAddrs) == 0 {
		dnsAddrs = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	}

	tunDev, tnet, err := netstack.CreateNetTUN(locals, dnsAddrs, mtu)
	if err != nil {
		return nil, err
	}

	bind := newLiteBind(bypassMark)
	dev := device.NewDevice(tunDev, bind, device.NewLogger(device.LogLevelSilent, ""))

	uapi, err := buildBaseUAPI(acct.PrivateKey, obf)
	if err != nil {
		dev.Close()
		return nil, err
	}
	if err := dev.IpcSet(uapi); err != nil {
		dev.Close()
		return nil, fmt.Errorf("IpcSet base: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("device up: %w", err)
	}

	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return tnet.DialContext(ctx, network, addr)
		},
	}

	return &Tunnel{
		dev:     dev,
		tnet:    tnet,
		acct:    acct,
		obf:     obf,
		client:  &http.Client{Transport: tr},
		dnsUsed: dnsAddrs,
	}, nil
}

// Close tears down the in-memory tunnel.
func (t *Tunnel) Close() {
	if t.dev != nil {
		t.dev.Close()
	}
}

// Net returns the underlying netstack network for custom TCP/UDP dials inside the tunnel.
func (t *Tunnel) Net() *netstack.Net {
	return t.tnet
}

// SetEndpointAndWait configures the WARP peer endpoint and waits for a WireGuard/AWG handshake.
func (t *Tunnel) SetEndpointAndWait(ctx context.Context, endpoint string, timeout time.Duration) bool {
	return t.setPeer(ctx, endpoint, timeout, "0.0.0.0/0, ::/0", KeepaliveSec)
}

func (t *Tunnel) setPeer(ctx context.Context, endpoint string, timeout time.Duration, routes string, keepalive int) bool {
	pubHex, err := b64ToHex(t.acct.PeerPublicKey)
	if err != nil {
		return false
	}
	var b strings.Builder
	fmt.Fprintf(&b, "replace_peers=true\n")
	fmt.Fprintf(&b, "public_key=%s\n", pubHex)
	fmt.Fprintf(&b, "endpoint=%s\n", endpoint)
	for _, route := range strings.Split(routes, ",") {
		fmt.Fprintf(&b, "allowed_ip=%s\n", strings.TrimSpace(route))
	}
	// Trigger the first handshake even when periodic keepalives are disabled.
	fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", max(1, keepalive))

	if err := t.dev.IpcSet(b.String()); err != nil {
		return false
	}

	deadline := time.Now().Add(timeout)
	wait := handshakeStart
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return false
		}
		conf, err := t.dev.IpcGet()
		if err == nil && hasHandshake(conf) {
			return true
		}
		time.Sleep(wait)
		if wait < handshakeMax {
			wait *= 2
		}
	}
	return false
}

// ConnectTunnel opens an in-memory tunnel and connects to endpoint with automatic socket reopen retry on timeout.
func ConnectTunnel(ctx context.Context, acct Account, obf Obfuscation, endpoint string, bypassMark uint32, dnsAddrs []netip.Addr, mtu int) (*Tunnel, error) {
	return ConnectProfile(ctx, acct, obf, endpoint, bypassMark, dnsAddrs, mtu, "0.0.0.0/0, ::/0", KeepaliveSec)
}

func ConnectProfile(ctx context.Context, acct Account, obf Obfuscation, endpoint string, bypassMark uint32, dnsAddrs []netip.Addr, mtu int, routes string, keepalive int) (*Tunnel, error) {
	if ep, err := netip.ParseAddrPort(endpoint); err != nil || !ep.Addr().Is4() || ep.Port() == 0 {
		return nil, errors.New("expected IPv4 endpoint with a nonzero port")
	}
	const maxAttempts = 2
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		tun, err := OpenTunnelWithMTU(acct, obf, bypassMark, dnsAddrs, mtu)
		if err != nil {
			return nil, err
		}
		if tun.setPeer(ctx, endpoint, DefaultHandshakeTimeout, routes, keepalive) {
			if keepalive == 0 {
				pub, _ := b64ToHex(acct.PeerPublicKey)
				if err := tun.dev.IpcSet("public_key=" + pub + "\npersistent_keepalive_interval=0\n"); err != nil {
					tun.Close()
					return nil, err
				}
			}
			return tun, nil
		}
		tun.Close()
	}
	return nil, fmt.Errorf("%w with %s", ErrHandshakeTimeout, endpoint)
}

func hasHandshake(ipc string) bool {
	idx := strings.Index(ipc, handshakeKey)
	if idx < 0 {
		return false
	}
	rest := ipc[idx+len(handshakeKey):]
	if nl := strings.IndexByte(rest, '\n'); nl >= 0 {
		rest = rest[:nl]
	}
	sec, err := strconv.ParseInt(strings.TrimSpace(rest), 10, 64)
	return err == nil && sec > 0
}

// FetchTrace queries https://1.1.1.1/cdn-cgi/trace inside the tunnel without needing DNS.
func (t *Tunnel) FetchTrace(ctx context.Context, timeout time.Duration) (TraceMeta, time.Duration, error) {
	return fetchTrace(ctx, t.client, timeout)
}

// CurrentTrace queries Cloudflare Trace over the host's current network route (not inside WARP).
func CurrentTrace(ctx context.Context, bypassMark uint32) (TraceMeta, error) {
	client, err := NewDirectHTTPClient("", bypassMark, 5*time.Second)
	if err != nil {
		return TraceMeta{}, err
	}
	client.CheckRedirect = noRedirect
	if tr, ok := client.Transport.(*http.Transport); ok {
		tr.DisableKeepAlives = true
		defer tr.CloseIdleConnections()
	}
	meta, _, err := fetchTrace(ctx, client, 5*time.Second)
	return meta, err
}

func fetchTrace(ctx context.Context, client *http.Client, timeout time.Duration) (TraceMeta, time.Duration, error) {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, "https://1.1.1.1/cdn-cgi/trace", nil)
	if err != nil {
		return TraceMeta{}, 0, err
	}

	t0 := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return TraceMeta{}, 0, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return TraceMeta{}, 0, fmt.Errorf("Cloudflare trace HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4097))
	if err != nil {
		return TraceMeta{}, 0, err
	}
	rtt := time.Since(t0)
	if len(body) > 4096 {
		return TraceMeta{}, rtt, errors.New("oversized Cloudflare trace response")
	}

	var meta TraceMeta
	for _, line := range strings.Split(string(body), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "ip":
			meta.ExitIP = v
		case "colo":
			meta.Colo = v
		case "loc":
			meta.Loc = v
		case "warp":
			meta.Warp = v
		}
	}
	if meta.Colo == "" {
		return meta, rtt, fmt.Errorf("missing colo in trace response")
	}
	if ip, err := netip.ParseAddr(meta.ExitIP); err != nil || !ip.IsGlobalUnicast() || ip.Zone() != "" {
		return TraceMeta{}, rtt, errors.New("missing or invalid exit IP in trace response")
	}
	if !traceCode(meta.Colo, 3) || (meta.Loc != "" && !traceCode(meta.Loc, 2)) {
		return TraceMeta{}, rtt, fmt.Errorf("invalid region code in trace response")
	}
	switch meta.Warp {
	case "on", "plus", "off":
	default:
		meta.Warp = "unknown"
	}
	meta.TraceMS = rtt.Milliseconds()
	return meta, rtt, nil
}

func traceCode(code string, size int) bool {
	if len(code) != size {
		return false
	}
	for _, v := range code {
		if v < 'A' || v > 'Z' {
			return false
		}
	}
	return true
}

// PingInside sends ICMP echoes to dst (e.g. 1.1.1.1) inside the tunnel to measure RTT and loss.
func (t *Tunnel) PingInside(dst netip.Addr, count int, timeout time.Duration) (time.Duration, float64) {
	pc, err := t.tnet.DialPingAddr(netip.Addr{}, dst)
	if err != nil {
		return 0, 1.0
	}
	defer pc.Close()

	sent := make([]time.Time, count)
	got := make([]bool, count)
	buf := make([]byte, 1500)
	var total time.Duration
	received := 0

	drain := func(deadline time.Time) {
		for received < count {
			_ = pc.SetReadDeadline(deadline)
			n, err := pc.Read(buf)
			if err != nil {
				return
			}
			msg, err := icmp.ParseMessage(1, buf[:n])
			if err != nil {
				continue
			}
			echo, ok := msg.Body.(*icmp.Echo)
			if !ok || echo.Seq < 0 || echo.Seq >= count || got[echo.Seq] || sent[echo.Seq].IsZero() {
				continue
			}
			got[echo.Seq] = true
			total += time.Since(sent[echo.Seq])
			received++
		}
	}

	for seq := 0; seq < count; seq++ {
		msg := icmp.Message{
			Type: ipv4.ICMPTypeEcho,
			Body: &icmp.Echo{ID: 0x5746, Seq: seq, Data: []byte("warpforge")},
		}
		if pkt, err := msg.Marshal(nil); err == nil {
			if _, err := pc.Write(pkt); err == nil {
				sent[seq] = time.Now()
			}
		}
		drain(time.Now().Add(150 * time.Millisecond))
	}
	drain(time.Now().Add(timeout))

	if received == 0 {
		return 0, 1.0
	}
	avg := total / time.Duration(received)
	loss := float64(count-received) / float64(count)
	return avg, loss
}

// ProbeHTTPS performs an HTTPS GET/HEAD/POST inside the tunnel (optionally pinning IP).
func (t *Tunnel) ProbeHTTPS(ctx context.Context, method, urlStr, pinIP string, body string, timeout time.Duration) (int, string, time.Duration, error) {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var bodyReader io.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(reqCtx, method, urlStr, bodyReader)
	if err != nil {
		return 0, "", 0, err
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}

	tr := &http.Transport{
		DisableKeepAlives: true,
		ForceAttemptHTTP2: true,
		DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			if pinIP != "" {
				_, port, _ := net.SplitHostPort(addr)
				if port == "" {
					port = "443"
				}
				netw := "tcp4"
				if paddr, perr := netip.ParseAddr(strings.TrimSpace(pinIP)); perr == nil && paddr.Is6() {
					netw = "tcp6"
				}
				return t.tnet.DialContext(dctx, netw, net.JoinHostPort(pinIP, port))
			}
			return t.tnet.DialContext(dctx, network, addr)
		},
	}
	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	t0 := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", 0, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, string(data), time.Since(t0), nil
}

func buildBaseUAPI(privKey string, obf Obfuscation) (string, error) {
	privHex, err := b64ToHex(privKey)
	if err != nil {
		return "", fmt.Errorf("private key: %w", err)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", privHex)
	fmt.Fprintf(&b, "jc=%d\n", obf.Jc)
	fmt.Fprintf(&b, "jmin=%d\n", obf.Jmin)
	fmt.Fprintf(&b, "jmax=%d\n", obf.Jmax)
	if obf.S1 > 0 {
		fmt.Fprintf(&b, "s1=%d\n", obf.S1)
	}
	if obf.S2 > 0 {
		fmt.Fprintf(&b, "s2=%d\n", obf.S2)
	}
	if obf.S3 > 0 {
		fmt.Fprintf(&b, "s3=%d\n", obf.S3)
	}
	if obf.S4 > 0 {
		fmt.Fprintf(&b, "s4=%d\n", obf.S4)
	}
	if obf.H1 > 0 {
		fmt.Fprintf(&b, "h1=%d\n", obf.H1)
	}
	if obf.H2 > 0 {
		fmt.Fprintf(&b, "h2=%d\n", obf.H2)
	}
	if obf.H3 > 0 {
		fmt.Fprintf(&b, "h3=%d\n", obf.H3)
	}
	if obf.H4 > 0 {
		fmt.Fprintf(&b, "h4=%d\n", obf.H4)
	}
	if strings.TrimSpace(obf.I1) != "" {
		fmt.Fprintf(&b, "i1=%s\n", strings.TrimSpace(obf.I1))
	}
	if strings.TrimSpace(obf.I2) != "" {
		fmt.Fprintf(&b, "i2=%s\n", strings.TrimSpace(obf.I2))
	}
	if obf.AWG30 || obf.AWG31 {
		if strings.TrimSpace(obf.ContentPadding) != "" {
			fmt.Fprintf(&b, "content_padding_addition=%s\n", strings.TrimSpace(obf.ContentPadding))
		}
		if strings.TrimSpace(obf.RekeyAfterTime) != "" {
			fmt.Fprintf(&b, "rekey_after_time=%s\n", strings.TrimSpace(obf.RekeyAfterTime))
		}
		if strings.TrimSpace(obf.RekeyTimeout) != "" {
			fmt.Fprintf(&b, "rekey_timeout=%s\n", strings.TrimSpace(obf.RekeyTimeout))
		}
		if strings.TrimSpace(obf.RejectAfterTime) != "" {
			fmt.Fprintf(&b, "reject_after_time=%s\n", strings.TrimSpace(obf.RejectAfterTime))
		}
		if strings.TrimSpace(obf.KeepaliveTimeout) != "" {
			fmt.Fprintf(&b, "keepalive_timeout=%s\n", strings.TrimSpace(obf.KeepaliveTimeout))
		}
		if strings.TrimSpace(obf.MaxHandshakeAttempts) != "" {
			fmt.Fprintf(&b, "max_handshake_attempts=%s\n", strings.TrimSpace(obf.MaxHandshakeAttempts))
		}
	}
	if obf.AWG31 {
		if obf.DisableCookies {
			fmt.Fprintf(&b, "disable_cookies=true\n")
		}
		if obf.RandomTrailers {
			fmt.Fprintf(&b, "random_trailers=true\n")
		}
	}
	return b.String(), nil
}
