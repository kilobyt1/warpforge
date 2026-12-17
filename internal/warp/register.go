package warp

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/curve25519"
	"warpforge/internal/fileutil"
)

const (
	regBaseURL      = "https://api.devices.cloudflare.com/v0a4005/reg"
	cfClientVersion = "a-6.11-2223"
	cfUserAgent     = "okhttp/3.12.1"
	DefaultPeerKey  = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
	DefaultIPv4     = "172.16.0.2"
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
	data, err := os.ReadFile(path)
	if err != nil {
		return Account{}, err
	}
	var a Account
	if err := json.Unmarshal(data, &a); err != nil {
		return Account{}, err
	}
	if a.PrivateKey == "" || a.PeerPublicKey == "" || a.IPv4 == "" {
		return Account{}, fmt.Errorf("%s: incomplete account data", path)
	}
	return a, nil
}

// SaveAccount writes the account JSON atomically with restricted 0600 permissions.
func SaveAccount(path string, a Account) error {
	data, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return err
	}
	return fileutil.WriteFileAtomic(path, data, 0600)
}

// NewDirectHTTPClient builds an HTTP client optionally using a proxy URL or SO_MARK bypass.
func NewDirectHTTPClient(proxyURL string, bypassMark uint32, timeout time.Duration) (*http.Client, error) {
	d := &net.Dialer{
		Timeout: timeout,
		Control: SocketControl(bypassMark, 0),
	}
	tr := &http.Transport{
		DialContext: d.DialContext,
	}
	if proxyURL != "" {
		u, err := url.Parse(proxyURL)
		if err != nil {
			return nil, fmt.Errorf("invalid proxy URL %q: %w", proxyURL, err)
		}
		tr.Proxy = http.ProxyURL(u)
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
	}, nil
}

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
		return Account{}, fmt.Errorf("parse registration response: %w", err)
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

	patchURL := fmt.Sprintf("%s/%s", regBaseURL, acct.ID)
	if _, err := doCFJSON(ctx, client, http.MethodPatch, patchURL, acct.Token, map[string]bool{"warp_enabled": true}); err != nil {
		return Account{}, fmt.Errorf("PATCH /reg/%s: %w", acct.ID, err)
	}
	return acct, nil
}

// LoadOrRegister reuses an existing account file when !fresh, registering a new device only when absent.
func LoadOrRegister(ctx context.Context, client *http.Client, accountPath string, fresh bool) (Account, error) {
	if !fresh && accountPath != "" {
		acct, err := LoadAccount(accountPath)
		if err == nil {
			return acct, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return Account{}, err
		}
	}
	return registerAndSave(ctx, client, accountPath)
}

func registerAndSave(ctx context.Context, client *http.Client, path string) (Account, error) {
	acct, err := RegisterWARP(ctx, client)
	if err == nil && path != "" {
		err = SaveAccount(path, acct)
	}
	return acct, err
}

// RotateOrRegister rotates the public key on an existing account file or registers fresh.
func RotateOrRegister(ctx context.Context, client *http.Client, accountPath string, fresh bool) (Account, error) {
	if !fresh && accountPath != "" {
		existing, err := LoadAccount(accountPath)
		if err == nil {
			if existing.ID == "" || existing.Token == "" {
				return Account{}, errors.New("rotation requires account ID and token")
			}
			priv, pub, err := GenerateKeypair()
			if err != nil {
				return Account{}, err
			}
			pending := strings.TrimSpace(accountPath) + ".pending"
			existing.PrivateKey = priv
			data, err := json.MarshalIndent(existing, "", "  ")
			if err != nil {
				return Account{}, err
			}
			if err := fileutil.CreatePrivate(pending, data); err != nil {
				return Account{}, fmt.Errorf("cannot reserve rotation recovery file: %w", err)
			}
			// A lost PATCH response does not imply the old key is still active.
			body, err := doCFJSON(ctx, client, http.MethodPatch, regBaseURL+"/"+existing.ID, existing.Token, map[string]string{"key": pub})
			var rotated Account
			if err == nil {
				rotated, err = parseRegResp(body, priv)
			}
			if err == nil {
				rotated.ID, rotated.Token = existing.ID, existing.Token
				err = SaveAccount(accountPath, rotated)
			}
			if err != nil {
				return Account{}, fmt.Errorf("rotation incomplete; check old account and new key in %s: %w", pending, err)
			}
			if err := os.Remove(pending); err != nil {
				return Account{}, fmt.Errorf("rotation saved; remove recovery file: %w", err)
			}
			return rotated, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return Account{}, err
		}
	}
	return registerAndSave(ctx, client, accountPath)
}

func doCFJSON(ctx context.Context, client *http.Client, method, urlStr, token string, payload any) ([]byte, error) {
	buf, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, urlStr, bytes.NewReader(buf))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", cfUserAgent)
	req.Header.Set("CF-Client-Version", cfClientVersion)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	return respBody, nil
}
