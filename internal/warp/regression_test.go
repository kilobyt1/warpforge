package warp

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

type testTransport func(*http.Request) (*http.Response, error)

func (f testTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestRotationLostReply(t *testing.T) {
	path := filepath.Join(t.TempDir(), "account.json")
	old := Account{ID: "test", Token: "token", PrivateKey: "old", PeerPublicKey: "peer", IPv4: DefaultIPv4}
	if err := SaveAccount(path, old); err != nil {
		t.Fatal(err)
	}
	calls := 0
	client := &http.Client{Transport: testTransport(func(req *http.Request) (*http.Response, error) {
		calls++
		next, err := LoadAccount(path + ".pending")
		if err != nil || next.PrivateKey == old.PrivateKey || req.Method != "PATCH" {
			t.Fatal("expected staged key before PATCH", err)
		}
		return nil, errors.New("lost reply")
	})}
	for range 2 {
		if _, err := RotateOrRegister(context.Background(), client, path, false); err == nil {
			t.Fatal("expected rotation error")
		}
	}
	got, err := LoadAccount(path)
	if got != old || err != nil || calls != 1 {
		t.Fatal("old key changed or extra network request", calls, err)
	}
	if _, err := os.Stat(path + ".pending"); err != nil {
		t.Fatal(err)
	}
}

func TestFullPoolSampling(t *testing.T) {
	if n := len(buildCandidates(254, nil)); n != 254*len(warpPoolsV4) {
		t.Fatal("missing addresses", n)
	}
}
