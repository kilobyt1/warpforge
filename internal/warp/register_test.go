package warp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// All HTTP interactions in these tests terminate in the test process.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func reply(code int, data string) (*http.Response, error) {
	return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(data))}, nil
}

func testAccount(t *testing.T) Account {
	t.Helper()
	priv, peer, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	return Account{
		ID: "test-device", Token: "test-token", PrivateKey: priv,
		PeerPublicKey: peer, IPv4: DefaultIPv4, IPv6: "2001:db8::1",
	}
}

func TestRegisterSendsOnlyPublicKeyAndEnablesWARP(t *testing.T) {
	peer := testAccount(t).PeerPublicKey
	var submitted string
	requests := 0
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		requests++
		switch requests {
		case 1:
			if r.Method != "POST" || r.URL.String() != regBaseURL || r.Header.Get("Authorization") != "" {
				t.Fatal("unexpected registration request")
			}
			var body map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body) != 1 {
				t.Fatal("expected a single registration key")
			}
			submitted = body["key"]
			if _, err := decodeKey(submitted); err != nil {
				t.Fatal(err)
			}
			return reply(201, fmt.Sprintf("{\"id\":\"device\",\"token\":\"test\",\"config\":{\"peers\":[{\"public_key\":%q}]}}", peer))
		case 2:
			if r.Method != "PATCH" || r.URL.String() != regBaseURL+"/device" || r.Header.Get("Authorization") != "Bearer test" {
				t.Fatal("unexpected activation request")
			}
			return reply(204, "")
		default:
			t.Fatal("unexpected additional registration request")
			return nil, nil
		}
	})}
	a, err := LoadOrRegister(t.Context(), client, filepath.Join(t.TempDir(), "absent.json"), false)
	if err != nil {
		t.Fatal(err)
	}
	if requests != 2 || a.PrivateKey == submitted || a.PeerPublicKey != peer || a.IPv4 != DefaultIPv4 {
		t.Fatal("incorrect registration result")
	}
}

func TestRegisterInvalidResponseStopsBeforeActivation(t *testing.T) {
	peer := testAccount(t).PeerPublicKey
	for _, invalid := range []string{
		"not-json",
		"{}",
		fmt.Sprintf("{\"config\":{\"peers\":[{\"public_key\":%q}]}}", peer),
		fmt.Sprintf("{\"id\":\"../other\",\"token\":\"test\",\"config\":{\"peers\":[{\"public_key\":%q}]}}", peer),
		strings.Repeat("x", maxAccountBytes+1),
	} {
		client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Method != "POST" {
				t.Fatal("unexpected activation")
			}
			return reply(200, invalid)
		})}
		if _, err := RegisterWARP(t.Context(), client); err == nil {
			t.Fatal("accepted invalid registration response")
		}
	}
}

func TestCachedAccountPreservesPreviouslyExportedKeys(t *testing.T) {
	path := filepath.Join(t.TempDir(), "account.json")
	want := testAccount(t)
	if err := SaveAccount(path, want); err != nil {
		t.Fatal(err)
	}
	bad := want
	bad.PrivateKey = "invalid"
	if err := SaveAccount(path, bad); err == nil {
		t.Fatal("overwrote a valid account with invalid keys")
	}
	got, err := LoadOrRegister(t.Context(), nil, path, false)
	if err != nil || got != want {
		t.Fatalf("cached account not reused unchanged: %v", err)
	}
	if err := os.WriteFile(path, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		t.Fatal("corrupt cache must not trigger registration")
		return nil, nil
	})}
	if _, err := LoadOrRegister(t.Context(), client, path, false); err == nil {
		t.Fatal("corrupt account accepted")
	}
}

func TestRotateDoesNotReregisterOrExposeResponse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "account.json")
	old := testAccount(t)
	if err := SaveAccount(path, old); err != nil {
		t.Fatal(err)
	}
	status := http.StatusTooManyRequests
	calls := 0
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != "PATCH" {
			t.Fatal("rotation triggered a fresh registration")
		}
		if status == http.StatusNoContent {
			return reply(status, "")
		}
		return reply(status, old.Token)
	})}
	_, err := RotateOrRegister(t.Context(), client, path, false)
	if err == nil || !strings.Contains(err.Error(), "429") || strings.Contains(err.Error(), old.Token) || calls != 1 {
		t.Fatal("expected one failed, redacted request showing the HTTP status")
	}
	status = http.StatusNoContent
	got, err := RotateOrRegister(t.Context(), client, path, false)
	if err != nil || got.ID != old.ID || got.Token != old.Token || got.PrivateKey == old.PrivateKey || calls != 2 {
		t.Fatalf("explicit rotation failed: %v", err)
	}
}

func TestRegistrationTransportErrorDoesNotDiscloseIdentity(t *testing.T) {
	a := testAccount(t)
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return nil, fmt.Errorf("proxy error at %s: %s", r.URL, r.Header.Get("Authorization"))
	})}
	_, err := rotateAccount(t.Context(), client, a)
	if err == nil || strings.Contains(err.Error(), a.ID) || strings.Contains(err.Error(), a.Token) || strings.Contains(err.Error(), regBaseURL) {
		t.Fatal("expected an anonymized transport error")
	}
	for _, cause := range []error{context.DeadlineExceeded, context.Canceled} {
		if !errors.Is(registrationError(fmt.Errorf("private URL: %w", cause)), cause) {
			t.Fatal("cancellation lost during redaction")
		}
	}
}

func TestAccountValidation(t *testing.T) {
	valid := testAccount(t)
	valid.IPv4 += "/32"
	valid.IPv6 += "/128"
	valid.ID, valid.Token = "", ""
	if err := ValidateAccount(valid); err != nil {
		t.Fatal(err)
	}
	for _, corrupt := range []func(*Account){
		func(a *Account) { a.PrivateKey = base64.StdEncoding.EncodeToString(make([]byte, 32)) },
		func(a *Account) { a.PrivateKey += "\n" },
		func(a *Account) { a.PeerPublicKey = "YmFk" },
		func(a *Account) { a.IPv4 = "2001:db8::1" },
		func(a *Account) { a.IPv4 = "172.16.0.2/invalid" },
		func(a *Account) { a.IPv6 = "192.0.2.1" },
		func(a *Account) { a.IPv6 = "2001:db8::2%zone" },
		func(a *Account) { a.ID, a.Token = "dev", "in\nvalid" },
	} {
		a := valid
		corrupt(&a)
		if err := ValidateAccount(a); err == nil {
			t.Fatal("invalid account accepted")
		}
	}
}

func TestProxyURLDoesNotLeakCredentials(t *testing.T) {
	info := url.UserPassword("test", "secret").String()
	for _, invalid := range []string{
		info + "@localhost", "http://" + info + "@localhost:0", "socks5://secret@",
		"http://secret@localhost:65536", "https://secret%zz@host", "ftp://secret@host",
	} {
		if _, err := NewDirectHTTPClient(invalid, 0, time.Second); err == nil || strings.Contains(err.Error(), "secret") {
			t.Fatal("invalid proxy accepted or credentials included in error")
		}
	}
	for _, valid := range []string{"", "https://proxy.example", "socks5://" + info + "@127.0.0.1:1080", "http://[::1]:8090"} {
		client, err := NewDirectHTTPClient(valid, 0, 0)
		if err != nil || client.Timeout <= 0 || !errors.Is(client.CheckRedirect(nil, nil), http.ErrUseLastResponse) {
			t.Fatalf("invalid client defaults: %v", err)
		}
	}
}

func TestCancelledRegistration(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := LoadOrRegister(ctx, nil, "", true); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled registration: %v", err)
	}
}
