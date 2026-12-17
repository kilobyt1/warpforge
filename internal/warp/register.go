package warp

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"warpforge/internal/fileutil"

	"golang.org/x/crypto/curve25519"
)

const (
	regBaseURL      = "https://api.devices.cloudflare.com/v0a4005/reg"
	cfClientVersion = "a-6.11-2223"
	cfUserAgent     = "okhttp/3.12.1"
	DefaultIPv4     = "172.16.0.2"
	maxAccountBytes = 64 << 10
)

// Account holds locally generated keys and Cloudflare WARP device registration details.
type Account struct {
	ID            string `json:"id"`
	Token         string `json:"token"`
	PrivateKey    string `json:"private_key"`
	PeerPublicKey string `json:"peer_public_key"`
	IPv4          string `json:"ipv4"`
	IPv6          string `json:"ipv6,omitempty"`
}

// GenerateKeypair generates a local X25519 keypair; the private key never leaves the host.
func GenerateKeypair() (privB64, pubB64 string, err error) {
	var priv [32]byte
	if _, err = rand.Read(priv[:]); err != nil {
		return "", "", err
	}
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64

	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(priv[:]),
		base64.StdEncoding.EncodeToString(pub), nil
}

// LoadAccount reads an existing WARP account JSON file.
func LoadAccount(path string) (Account, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return Account{}, err
	}
	if !info.Mode().IsRegular() {
		return Account{}, fmt.Errorf("%s: expected a regular account file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return Account{}, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxAccountBytes+1))
	if err != nil {
		return Account{}, err
	}
	if len(data) > maxAccountBytes {
		return Account{}, fmt.Errorf("%s: account file exceeds %d bytes", path, maxAccountBytes)
	}
	var a Account
	if err := json.Unmarshal(data, &a); err != nil {
		return Account{}, fmt.Errorf("%s: invalid account JSON", path)
	}
	if err := ValidateAccount(a); err != nil {
		return Account{}, fmt.Errorf("%s: %w", path, err)
	}
	return a, nil
}

// SaveAccount writes the account JSON with restricted 0600 permissions.
func SaveAccount(path string, a Account) error {
	return writeAccount(path, a, fileutil.WriteFile)
}

// CreateAccount preserves an existing cache even if a concurrent instance was
// the first to finish registration.
func CreateAccount(path string, a Account) error {
	return writeAccount(path, a, fileutil.CreateFile)
}

func writeAccount(path string, a Account, publish func(string, []byte, os.FileMode) error) error {
	if err := ValidateAccount(a); err != nil {
		return err
	}
	data, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return err
	}
	if len(data) > maxAccountBytes {
		return fmt.Errorf("account exceeds %d bytes", maxAccountBytes)
	}
	return publish(path, data, 0600)
}

// ValidateProxyURL intentionally excludes the supplied URL from error messages:
// userinfo may contain a password.
func ValidateProxyURL(proxyURL string) error {
	if proxyURL == "" {
		return nil
	}
	u, err := url.Parse(proxyURL)
	if err != nil || u.Hostname() == "" || strings.HasSuffix(u.Host, ":") ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("invalid registration proxy URL, expected scheme://host[:port]")
	}
	switch u.Scheme {
	case "http", "https", "socks5", "socks5h":
	default:
		return errors.New("registration proxy scheme must be http, https, socks5 or socks5h")
	}
	if u.Port() != "" {
		if p, err := strconv.ParseUint(u.Port(), 10, 16); err != nil || p == 0 {
			return errors.New("registration proxy port must be between 1 and 65535")
		}
	}
	return nil
}

// NewDirectHTTPClient builds an HTTP client optionally using a proxy URL or SO_MARK bypass.
func NewDirectHTTPClient(proxyURL string, bypassMark uint32, timeout time.Duration) (*http.Client, error) {
	if err := ValidateProxyURL(proxyURL); err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	d := &net.Dialer{
		Timeout: timeout,
		Control: SocketControl(bypassMark, 0),
	}
	tr := &http.Transport{
		DialContext: d.DialContext,
	}
	if proxyURL != "" {
		u, _ := url.Parse(proxyURL)
		tr.Proxy = http.ProxyURL(u)
	}
	return &http.Client{
		Timeout:       timeout,
		Transport:     tr,
		CheckRedirect: noRedirect,
	}, nil
}

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

type regResp struct {
	ID     string `json:"id"`
	Token  string `json:"token"`
	Config struct {
		Peers []struct {
			PublicKey string `json:"public_key"`
		} `json:"peers"`
		Interface struct {
			Addresses struct {
				V4 string `json:"v4"`
				V6 string `json:"v6"`
			} `json:"addresses"`
		} `json:"interface"`
	} `json:"config"`
}

func parseRegResp(body []byte, privKey string) (Account, error) {
	var r regResp
	if err := json.Unmarshal(body, &r); err != nil {
		return Account{}, errors.New("invalid registration JSON")
	}
	if len(r.Config.Peers) == 0 || r.Config.Peers[0].PublicKey == "" {
		return Account{}, errors.New("registration response missing peer public key")
	}
	ipv4 := r.Config.Interface.Addresses.V4
	if ipv4 == "" {
		ipv4 = DefaultIPv4
	}
	return Account{
		ID:            r.ID,
		Token:         r.Token,
		PrivateKey:    privKey,
		PeerPublicKey: r.Config.Peers[0].PublicKey,
		IPv4:          ipv4,
		IPv6:          r.Config.Interface.Addresses.V6,
	}, nil
}

// RegisterWARP registers a fresh WARP device directly with Cloudflare's official API.
func RegisterWARP(ctx context.Context, client *http.Client) (Account, error) {
	if err := ctx.Err(); err != nil {
		return Account{}, err
	}
	priv, pub, err := GenerateKeypair()
	if err != nil {
		return Account{}, err
	}

	body, err := doCFJSON(ctx, client, http.MethodPost, regBaseURL, "", map[string]string{"key": pub})
	if err != nil {
		return Account{}, fmt.Errorf("POST /reg: %w", err)
	}
	acct, err := parseRegResp(body, priv)
	if err != nil {
		return Account{}, err
	}
	if err := validateCredentials(acct); err != nil {
		return Account{}, err
	}
	if err := ValidateAccount(acct); err != nil {
		return Account{}, fmt.Errorf("invalid registration response: %w", err)
	}

	patchURL := fmt.Sprintf("%s/%s", regBaseURL, acct.ID)
	if _, err := doCFJSON(ctx, client, http.MethodPatch, patchURL, acct.Token, map[string]bool{"warp_enabled": true}); err != nil {
		return Account{}, fmt.Errorf("enable WARP: %w", err)
	}
	return acct, nil
}

// LoadOrRegister reuses an existing account without invalidating previously
// exported profiles. Only an absent cache or explicit fresh request registers.
// The caller owns persistence via SaveAccount.
func LoadOrRegister(ctx context.Context, client *http.Client, accountPath string, fresh bool) (Account, error) {
	return accountForRun(ctx, client, accountPath, fresh, false)
}

// RotateOrRegister explicitly rotates the public key of an existing device.
// A rejected or ambiguous PATCH must never trigger a second registration.
func RotateOrRegister(ctx context.Context, client *http.Client, accountPath string, fresh bool) (Account, error) {
	return accountForRun(ctx, client, accountPath, fresh, true)
}

func accountForRun(ctx context.Context, client *http.Client, accountPath string, fresh, rotate bool) (Account, error) {
	if err := ctx.Err(); err != nil {
		return Account{}, err
	}
	if !fresh && accountPath != "" {
		existing, err := LoadAccount(accountPath)
		if err == nil {
			if !rotate {
				return existing, nil
			}
			return rotateAccount(ctx, client, existing)
		}
		if rotate || !errors.Is(err, os.ErrNotExist) {
			return Account{}, err
		}
	}
	return RegisterWARP(ctx, client)
}

func rotateAccount(ctx context.Context, client *http.Client, existing Account) (Account, error) {
	if err := validateCredentials(existing); err != nil {
		return Account{}, fmt.Errorf("cannot rotate key: %w", err)
	}
	priv, pub, err := GenerateKeypair()
	if err != nil {
		return Account{}, err
	}
	patchURL := regBaseURL + "/" + existing.ID
	body, err := doCFJSON(ctx, client, http.MethodPatch, patchURL, existing.Token, map[string]string{"key": pub})
	if err != nil {
		return Account{}, fmt.Errorf("rotate WARP key: %w", err)
	}
	if len(body) == 0 {
		// A successful PATCH with no representation leaves peer details intact.
		existing.PrivateKey = priv
		return existing, nil
	}
	rotated, err := parseRegResp(body, priv)
	if err != nil {
		return Account{}, fmt.Errorf("rotate WARP key: %w", err)
	}
	if rotated.ID != "" && rotated.ID != existing.ID {
		return Account{}, errors.New("unexpected device ID in rotation response")
	}
	rotated.ID = existing.ID
	if rotated.Token == "" {
		rotated.Token = existing.Token
	}
	if err := ValidateAccount(rotated); err != nil {
		return Account{}, fmt.Errorf("invalid rotation response: %w", err)
	}
	return rotated, nil
}

// A transport error may include a URL containing the device ID, a proxy
// address or server-controlled strings. Return only the failure category.
func registrationError(err error) error {
	var netErr net.Error
	var certErr *tls.CertificateVerificationError
	var dnsErr *net.DNSError
	switch {
	case errors.Is(err, context.Canceled):
		return context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		return context.DeadlineExceeded
	case errors.As(err, &netErr) && netErr.Timeout():
		return errors.New("Cloudflare registration timed out")
	case errors.As(err, &certErr):
		return errors.New("Cloudflare registration TLS verification failed")
	case errors.As(err, &dnsErr):
		return errors.New("Cloudflare registration DNS lookup failed")
	default:
		return errors.New("Cloudflare registration request failed, check the network and proxy")
	}
}

func doCFJSON(ctx context.Context, client *http.Client, method, urlStr, token string, payload any) ([]byte, error) {
	if client == nil {
		return nil, errors.New("missing WARP registration HTTP client")
	}
	buf, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, urlStr, bytes.NewReader(buf))
	if err != nil {
		return nil, registrationError(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", cfUserAgent)
	req.Header.Set("CF-Client-Version", cfClientVersion)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, registrationError(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Upstream errors can echo device details or token values.
		return nil, fmt.Errorf("Cloudflare HTTP %d (%s)", resp.StatusCode, http.StatusText(resp.StatusCode))
	}
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxAccountBytes+1))
	if err != nil {
		return nil, registrationError(err)
	}
	if len(respBody) > maxAccountBytes {
		return nil, errors.New("registration response too large")
	}
	return respBody, nil
}
