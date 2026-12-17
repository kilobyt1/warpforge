package warp

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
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

// TraceMeta holds Cloudflare WARP edge metadata retrieved inside the tunnel.
type TraceMeta struct {
	ExitIP    string
	Colo      string
	Loc       string
	Warp      string
	TraceMS   int64
	ConnectMS int64
}

// Active reports an explicit acknowledgement by Cloudflare. A handshake or a
// changed exit address alone does not establish that WARP is active.
func (meta TraceMeta) Active() bool {
	return meta.Warp == "on" || meta.Warp == "plus"
}

// Tunnel wraps an in-memory AmneziaWG userspace device + gVisor netstack.
type Tunnel struct {
	dev       *device.Device
	tnet      *netstack.Net
	peerHex   string
	ipv6      bool
	client    *http.Client
	closeOnce sync.Once
}

func b64ToHex(b64 string) (string, error) {
	raw, err := decodeKey(b64)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

// OpenTunnel starts an isolated userspace AmneziaWG tunnel in memory (no OS interface created).
func OpenTunnel(acct Account, obf Obfuscation, bypassMark uint32, dnsAddrs []netip.Addr) (*Tunnel, error) {
	return OpenTunnelWithMTU(acct, obf, bypassMark, dnsAddrs, TunnelMTU)
}

// OpenTunnelWithMTU starts an isolated userspace AmneziaWG tunnel with custom MTU.
func OpenTunnelWithMTU(acct Account, obf Obfuscation, bypassMark uint32, dnsAddrs []netip.Addr, mtu int) (*Tunnel, error) {
	if err := ValidateMTU(mtu); err != nil {
		return nil, err
	}
	if mtu == 0 {
		mtu = TunnelMTU
	}
	locals, err := accountAddresses(acct)
	if err != nil {
		return nil, err
	}
	peerHex, err := b64ToHex(acct.PeerPublicKey)
	if err != nil {
		return nil, fmt.Errorf("peer public key: %w", err)
	}
	uapi, err := buildBaseUAPI(acct.PrivateKey, obf)
	if err != nil {
		return nil, err
	}
	for _, dns := range dnsAddrs {
		if !dns.IsGlobalUnicast() || dns.Zone() != "" || dns.Is4In6() {
			return nil, errors.New("invalid tunnel DNS address")
		}
		if dns.Is6() && acct.IPv6 == "" {
			return nil, errors.New("IPv6 DNS requires a WARP IPv6 address")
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
		peerHex: peerHex,
		ipv6:    acct.IPv6 != "",
		client:  &http.Client{Transport: tr, CheckRedirect: noRedirect},
	}, nil
}

// Close tears down the in-memory tunnel.
func (t *Tunnel) Close() {
	t.closeOnce.Do(func() {
		if t.client != nil {
			t.client.CloseIdleConnections()
		}
		if t.dev != nil {
			t.dev.Close()
		}
	})
}

// Net returns the underlying netstack network for custom TCP/UDP dials inside the tunnel.
func (t *Tunnel) Net() *netstack.Net {
	return t.tnet
}

// SetEndpointAndWait configures the WARP peer endpoint and waits for a WireGuard/AWG handshake.
func (t *Tunnel) SetEndpointAndWait(ctx context.Context, endpoint string, timeout time.Duration) bool {
	return t.setEndpointAndWait(ctx, endpoint, timeout) == nil
}

func (t *Tunnel) setEndpointAndWait(ctx context.Context, endpoint string, timeout time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ValidateEndpoint(endpoint); err != nil {
		return err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "replace_peers=true\n")
	fmt.Fprintf(&b, "public_key=%s\n", t.peerHex)
	fmt.Fprintf(&b, "endpoint=%s\n", endpoint)
	fmt.Fprintf(&b, "allowed_ip=0.0.0.0/0\n")
	if t.ipv6 {
		fmt.Fprintf(&b, "allowed_ip=::/0\n")
	}
	fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", KeepaliveSec)

	if err := t.dev.IpcSet(b.String()); err != nil {
		return fmt.Errorf("configure tunnel peer: %w", err)
	}
	return waitForHandshake(ctx, timeout, t.dev.IpcGet)
}

func waitForHandshake(ctx context.Context, timeout time.Duration, read func() (string, error)) error {
	pollCtx, cancel := context.WithTimeoutCause(ctx, timeout, ErrHandshakeTimeout)
	defer cancel()
	wait := handshakeStart
	for {
		if err := context.Cause(pollCtx); err != nil {
			return err
		}
		conf, err := read()
		if err != nil {
			return fmt.Errorf("read handshake state: %w", err)
		}
		if hasHandshake(conf) {
			return context.Cause(pollCtx)
		}
		select {
		case <-pollCtx.Done():
			return context.Cause(pollCtx)
		case <-time.After(wait):
			wait = min(2*wait, handshakeMax)
		}
	}
}

// ConnectTunnel opens an in-memory tunnel and connects to endpoint with automatic socket reopen retry on timeout.
func ConnectTunnel(ctx context.Context, acct Account, obf Obfuscation, endpoint string, bypassMark uint32, dnsAddrs []netip.Addr, mtu int) (*Tunnel, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := ValidateEndpoint(endpoint); err != nil {
		return nil, err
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
		err = tun.setEndpointAndWait(ctx, endpoint, DefaultHandshakeTimeout)
		if err == nil {
			return tun, nil
		}
		tun.Close()
		if !errors.Is(err, ErrHandshakeTimeout) {
			return nil, err
		}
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

// CurrentTrace uses the ordinary OS route without creating a tunnel. Never
// call it as fallback for a WARP failure: it is an explicit comparison only.
func CurrentTrace(ctx context.Context) (TraceMeta, error) {
	tr := &http.Transport{DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	meta, _, err := fetchTrace(ctx, &http.Client{Transport: tr, CheckRedirect: noRedirect}, 5*time.Second)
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
		return TraceMeta{}, rtt, fmt.Errorf("invalid region in trace response")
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
	return t.pingInside(context.Background(), dst, count, timeout)
}

func (t *Tunnel) pingInside(ctx context.Context, dst netip.Addr, count int, timeout time.Duration) (time.Duration, float64) {
	if count <= 0 || count > 65535 || timeout <= 0 || ctx.Err() != nil {
		return 0, 1
	}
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
		for received < count && ctx.Err() == nil && time.Now().Before(deadline) {
			// Limit the time a cancelled operation can spend blocked in Read.
			wake := time.Now().Add(150 * time.Millisecond)
			if deadline.Before(wake) {
				wake = deadline
			}
			if err := pc.SetReadDeadline(wake); err != nil {
				return
			}
			n, err := pc.Read(buf)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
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
		if ctx.Err() != nil {
			return 0, 1
		}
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
	if req.URL.Scheme != "https" || req.URL.Hostname() == "" || req.URL.User != nil {
		return 0, "", 0, errors.New("probe requires an HTTPS URL without credentials")
	}
	pinNetwork := "tcp4"
	if pinIP != "" {
		ip, err := netip.ParseAddr(pinIP)
		if err != nil || !ip.IsGlobalUnicast() || ip.Zone() != "" || ip.Is4In6() {
			return 0, "", 0, errors.New("invalid probe IP")
		}
		if ip.Is6() {
			if !t.ipv6 {
				return 0, "", 0, errors.New("IPv6 probe requires a WARP IPv6 address")
			}
			pinNetwork = "tcp6"
		}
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
				return t.tnet.DialContext(dctx, pinNetwork, net.JoinHostPort(pinIP, port))
			}
			return t.tnet.DialContext(dctx, network, addr)
		},
	}
	client := &http.Client{
		Transport:     tr,
		CheckRedirect: noRedirect,
	}

	t0 := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", 0, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, string(data), time.Since(t0), err
}

func buildBaseUAPI(privKey string, obf Obfuscation) (string, error) {
	if err := ValidateObfuscation(obf); err != nil {
		return "", err
	}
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
