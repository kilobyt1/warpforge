package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"warpforge/internal/config"
	"warpforge/internal/dns"
	"warpforge/internal/warp"
)

// Synthetic, local-only fixtures. Tests never need a WARP registration.
func testAccount(t *testing.T) warp.Account {
	t.Helper()
	secret, public, err := warp.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	return warp.Account{PrivateKey: secret, PeerPublicKey: public, IPv4: "172.16.0.2", IPv6: "2001:db8::2", ID: "test-device", Token: "not-a-real-credential"}
}

func invoke(t *testing.T, cmd string, req any, wantOK bool) map[string]any {
	t.Helper()
	input, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	rc := serveAPI(t.Context(), []string{cmd}, bytes.NewReader(input), &out)
	result := map[string]any{}
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if (rc == 0) != wantOK || (result["error"] != nil) == wantOK {
		t.Fatalf("%s exit %d (wanted success=%t), error=%v", cmd, rc, wantOK, result["error"])
	}
	return result
}

func TestAPIPresetRenderAndSave(t *testing.T) {
	dir := t.TempDir()
	account := testAccount(t)
	for _, version := range []string{"1.5", "2.0", "3.0", "3.1"} {
		preset := invoke(t, "preset", map[string]string{"version": version}, true)
		path := filepath.Join(dir, version+".conf")
		req := map[string]any{"account": account, "obfuscation": preset, "options": config.RenderOptions{DNS: []string{"192.0.2.1", "192.0.2.1"}, Endpoint: "192.0.2.2:1234", MTU: 1400, Keepalive: 10}}
		preview := invoke(t, "render", req, true)["conf"].(string)
		if strings.Contains(preview, account.Token) || strings.Contains(preview, account.ID) || !strings.Contains(preview, "PrivateKey = "+account.PrivateKey) || strings.Count(preview, "192.0.2.1") != 1 {
			t.Error("wrong config fields")
		}
		req["out_path"] = path
		invoke(t, "render", req, true)
		invoke(t, "render", req, false)
		verify := func() {
			t.Helper()
			b, err := os.ReadFile(path)
			if err != nil || string(b) != preview {
				t.Fatal("preview and saved profile differ")
			}
		}
		verify()
		req["overwrite"] = true
		invoke(t, "render", req, true)
		req["options"] = config.RenderOptions{DNS: []string{"192.0.2.1"}, Endpoint: "invalid"}
		invoke(t, "render", req, false)
		verify()
	}
}

func TestSavePreviewIsExactOfflineAndDoesNotEchoSecrets(t *testing.T) {
	t.Chdir(t.TempDir())
	a := testAccount(t)
	text := "[Interface]\r\nPrivateKey = " + a.PrivateKey + " # preserve\r\n[Peer]\r\nPublicKey=" + a.PeerPublicKey + "\r\n# edited"
	req := map[string]any{"conf": text, "path": "edited.conf", "account_path": "account.json", "providers_path": "catalog.json"}
	result := invoke(t, "save-preview", req, true)
	if len(result) != 1 || result["ok"] != true {
		t.Fatal("unexpected response body")
	}
	invoke(t, "save-preview", req, false)
	req["overwrite"] = true
	for _, invalid := range []string{"", "\x00" + text, strings.Replace(text, a.PrivateKey, "********", 1),
		strings.Replace(text, a.PeerPublicKey, "", 1), text + "\nPresharedKey = ********",
		text + "\nPrivateKey = " + a.PrivateKey, text + "\n[Peer]\n# no key"} {
		req["conf"] = invalid
		fail := invoke(t, "save-preview", req, false)
		reply, _ := json.Marshal(fail)
		if bytes.Contains(reply, []byte(a.PrivateKey)) || bytes.Contains(reply, []byte(a.PeerPublicKey)) {
			t.Fatal("leaked key in error")
		}
	}
	if data, err := os.ReadFile("edited.conf"); err != nil || string(data) != text {
		t.Fatal("invalid edits damaged the original")
	}
	req["conf"] = text + "\n# updated"
	invoke(t, "save-preview", req, true)
	for _, target := range []string{"account.json", " ./catalog.json ", "warp-account.json", dns.DefaultProvidersFile, "  "} {
		req["path"] = target
		invoke(t, "save-preview", req, false)
	}
	files, err := os.ReadDir(".")
	if err != nil || len(files) != 1 {
		t.Fatal("unexpected file created during export")
	}
	if data, err := os.ReadFile("edited.conf"); err != nil || string(data) != req["conf"] {
		t.Fatal("edited text did not round-trip")
	}
}

func TestAPICacheDoesNotRotate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "profile.json")
	acct := testAccount(t)
	if err := warp.SaveAccount(path, acct); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(path)
	result := invoke(t, "register", map[string]any{"account_path": path}, true)
	legacy := invoke(t, "register", map[string]any{"account_path": path, "reuse": true}, true)
	if legacy["private_key"] != acct.PrivateKey {
		t.Fatal("legacy GUI request changed the key")
	}
	invoke(t, "register", map[string]any{"account_path": path, "reuse": true, "rotate": true}, false)
	after, _ := os.Stat(path)
	if !os.SameFile(before, after) || result["private_key"] != acct.PrivateKey {
		t.Fatal("reading cache must not rewrite or rotate it")
	}
	invoke(t, "register", map[string]any{"account_path": path, "rotate": true, "fresh": true}, false)
	if err := os.WriteFile(path, []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	invoke(t, "register", map[string]string{"account_path": path}, false)
}

func TestWrongFieldCannotEchoSensitiveInput(t *testing.T) {
	var out bytes.Buffer
	if serveAPI(t.Context(), []string{"register"}, strings.NewReader("{\"sensitive-placeholder\":true}"), &out) != 1 ||
		strings.Contains(out.String(), "sensitive-placeholder") {
		t.Fatal("unknown field leaked into an error response")
	}
}

func TestAPIRejectsInvalidInputBeforeNetwork(t *testing.T) {
	for _, entry := range []struct{ cmd, body string }{
		{"register", "{"}, {"register", "[]"}, {"register", "null"}, {"register", ""}, {"register", `{"fresh":false,"rotat":true}`},
		{"register", "{} {}"}, {"preset", "{} garbage"}, {"register", strings.Repeat(" ", apiBodyLimit+2)},
		{"save-preview", "{\"conf\":\"\xff\"}"},
		{"preset", `{"version":"future"}`}, {"unknown", "{}"}, {"scan-dns", `{"service_keys":["unknown_service"]}`},
		{"scan-dns", `{"probes":11}`}, {"scan-dns", `{"providers":[]}`},
		{"scan-endpoints", "{}"}, {"smoke", "{}"}, {"render", "{}"}, {"save-providers", "{}"},
	} {
		var out bytes.Buffer
		if serveAPI(t.Context(), []string{entry.cmd}, strings.NewReader(entry.body), &out) != 1 || !json.Valid(out.Bytes()) || !strings.Contains(out.String(), `"error"`) {
			t.Fatalf("expected JSON error for %s", entry.cmd)
		}
	}
	for _, args := range [][]string{nil, {"env", "invalid"}} {
		if serveAPI(t.Context(), args, strings.NewReader(""), io.Discard) != 1 {
			t.Error("accepted invalid subcommand count")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := dispatch(ctx, []string{"register"}, strings.NewReader("{}")); !errors.Is(err, context.Canceled) {
		t.Error("ignored cancellation")
	}
}

func TestAPICatalog(t *testing.T) {
	t.Chdir(t.TempDir())
	providers := []dns.ProviderSpec{{Key: "local-test", Label: "Example", StaticIPs: []string{"192.0.2.1"}}}
	invoke(t, "save-providers", map[string]any{"providers": providers}, true)
	env := invoke(t, "env", nil, true)
	if len(env["providers"].([]any)) != 1 || env["active_vpn"] == nil {
		t.Fatal("catalog was not reloaded")
	}
	invoke(t, "save-providers", map[string]any{"providers": append(providers, providers...)}, false)
	if err := os.WriteFile(dns.DefaultProvidersFile, []byte("["), 0600); err != nil {
		t.Fatal(err)
	}
	invoke(t, "env", nil, false)
}

func TestExistingFilesAreNotReusedForDifferentPurposes(t *testing.T) {
	t.Chdir(t.TempDir())
	a := testAccount(t)
	providers := []dns.ProviderSpec{{Key: "test", Label: "Test", StaticIPs: []string{"192.0.2.1"}}}
	for _, path := range []string{"warp-account.json", "custom.json"} {
		if err := warp.CreateAccount(path, a); err != nil {
			t.Fatal(err)
		}
		if err := warp.CreateAccount(path, testAccount(t)); !errors.Is(err, os.ErrExist) {
			t.Fatalf("unexpected result for second writer: %v", err)
		}
		invoke(t, "save-providers", map[string]any{"path": " " + path + " ", "providers": providers}, false)
		if got, err := warp.LoadAccount(path); err != nil || got != a {
			t.Fatal("account was damaged")
		}
	}
	if err := os.WriteFile("document.json", []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := (registerOptions{Fresh: true, AccountPath: "document.json"}).check(); err == nil {
		t.Fatal("fresh registration accepted a different document")
	}
	if err := (registerOptions{Fresh: true, AccountPath: "custom.json"}).check(); err != nil {
		t.Fatal("fresh registration should allow a valid cache", err)
	}
	if err := checkOutputs("other.json", "account.json", " other.json ", true); err == nil {
		t.Fatal("catalog collision after trim")
	}
}

func TestChoices(t *testing.T) {
	catalog := []dns.ProviderSpec{{Key: "one", Label: "First"}, {Key: "two", Label: "Second"}}
	for _, keys := range [][]string{{"one", "missing"}, {"all", "two"}, {""}} {
		if _, err := selectProviders(catalog, keys); err == nil {
			t.Error("unexpected fallback", keys)
		}
	}
	chosen, err := selectProviders(catalog, []string{"two", "second", "TWO"})
	if err != nil || len(chosen) != 1 || chosen[0].Key != "two" {
		t.Error("duplicate service selection")
	}
	available := []dns.ServiceResult{
		{Category: dns.CatSmartPartial, HealthyIPs: []string{"192.0.2.1"}},
		{Category: dns.CatStandard, HealthyIPs: []string{"192.0.2.2"}},
	}
	if pickDefaultServiceIPs(nil) != nil || pickDefaultServiceIPs(available)[0] != "192.0.2.2" {
		t.Error("unexpected DNS fallback")
	}
	p := func(s string) *prompter { return newPrompter(t.Context(), strings.NewReader(s)) }
	if _, err := promptEndpointAction(p("")); err == nil {
		t.Error("EOF should not start a scan")
	}
	if ep, err := promptManualEndpoint(p("bad:0\n192.0.2.3:1234")); err != nil || ep != "192.0.2.3:1234" {
		t.Error("bad manual endpoint")
	}
	if ep, err := promptEndpointChoice(p("0\n2"), []warp.EndpointResult{{Endpoint: "A"}, {Endpoint: "B"}}); err != nil || ep != "B" {
		t.Error("wrong selection")
	}
	if selected, err := promptInitialServiceChoice(p("4\n1,2"), catalog); err != nil || len(selected) != 2 {
		t.Error("wrong DNS selection")
	}
	if ips, err := promptServiceChoice(p("999.2.3.4\n2,192.0.2.1,2"), available); err != nil || len(ips) != 2 || ips[0] != "192.0.2.2" {
		t.Error("bad resolver selection")
	}
	if v, err := promptAWGVersion(p("5\n4"), "2.0"); err != nil || v != "3.1" {
		t.Error("version selection")
	}
	if _, err := promptManualEndpoint(p("")); err == nil {
		t.Error("EOF loop")
	}
}

func TestCLIEndToEndOffline(t *testing.T) {
	t.Chdir(t.TempDir())
	run := func(args ...string) error { return runCLI(t.Context(), args, strings.NewReader("")) }
	for _, args := range [][]string{
		{"--dry-run", "--mtu", "0", "--dns", "bad"}, {"--dry-run", "--lang", "zz"}, {"--dry-run", "--workers", "0"}, {"--dry-run", "--sample", "-1"},
		{"--dry-run", "--strict", "--no-smoke"}, {"--dry-run", "--version", "5"}, {"--dry-run", "--endpoint", "invalid:1234"},
		{"--dry-run", "--dns-service", "nonexistent"}, {"--dry-run", "--dns-service", "all", "--dns", "192.0.2.2"},
		{"--dry-run", "--dns-probes", "-1"}, {"--dry-run", "--account", "duplicate", "--out", "./duplicate"},
		{"--dry-run", "--proxy", "not-a-url"}, {"--dry-run", "--rotate", "--fresh"}, {"--yes"}, {"--dry-run", "stray"},
		{"--dry-run", "--allowed-ips", "192.0.2.2/24"}, {"--dry-run", "--dns-file", "missing.json"},
	} {
		if err := run(args...); err == nil {
			t.Errorf("accepted %v", args)
		}
	}
	for _, version := range []string{"1.5", "2.0", "3.0", "3.1"} {
		if err := run("--dry-run", "--lang", "ru", "--version", version); err != nil {
			t.Fatal(err)
		}
	}
	if entries, _ := os.ReadDir("."); len(entries) > 0 {
		t.Error("dry run wrote files")
	}
	account := testAccount(t)
	if err := warp.SaveAccount("warp-account.json", account); err != nil {
		t.Fatal(err)
	}
	args := []string{"--yes", "--no-smoke", "--endpoint", "192.0.2.1:1234", "--dns", "192.0.2.2", "--ipv6", "--keepalive", "0"}
	if err := run(args...); err != nil {
		t.Fatal(err)
	}
	if err := run(args...); !errors.Is(err, os.ErrExist) {
		t.Fatalf("export overwrote file by default: %v", err)
	}
	if err := run(append(args, "--overwrite")...); err != nil {
		t.Fatal(err)
	}
	conf, err := os.ReadFile("awg-warp.conf")
	if err != nil || !bytes.Contains(conf, []byte("::/0")) || bytes.Contains(conf, []byte("PersistentKeepalive")) {
		t.Error("incorrect exported settings")
	}
	if err := runCLI(t.Context(), []string{"--dns", "192.0.2.2", "--no-smoke", "--out", "interactive.conf"}, strings.NewReader("2\n192.0.2.1:1234\n")); err != nil {
		t.Fatal(err)
	}
}

func TestSmokePolicy(t *testing.T) {
	for _, test := range []struct {
		code        int
		target, err string
		ok          bool
	}{
		{200, "Gemini", "", true}, {204, "Gemini", "", true}, {301, "Gemini", "", false}, {401, "Antigravity API", "", true},
		{401, "Gemini", "", false}, {403, "Antigravity API", "", false}, {429, "API", "", false}, {503, "API", "", false}, {200, "Gemini", "timeout", false},
	} {
		if checksPassed([]config.SmokeResult{{Target: test.target, Code: test.code, Err: test.err}}) != test.ok {
			t.Errorf("bad service classification %d", test.code)
		}
	}
	if checksPassed(nil) {
		t.Error("empty checks")
	}
}

func TestNetworkEnvironment(t *testing.T) {
	for _, name := range []string{"example-Xray", "wg0", "tun0", "cloudflare warp", "utun1"} {
		if !looksLikeVPN(name) {
			t.Error(name)
		}
	}
	if looksLikeVPN("Ethernet") {
		t.Error("unexpected VPN")
	}
	if v, e := parseMark("0x10"); v != 16 || e != nil {
		t.Error("hex rejected")
	}
	if _, e := parseMark("0xFFFFFFFFF"); e == nil {
		t.Error("mark overflow")
	}
}

func TestLogIntegration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "example.log")
	if err := os.WriteFile(path, []byte("token=secret-placeholder LOCATION_NOT_ELIGIBLE Detected location: RU."), 0600); err != nil {
		t.Fatal(err)
	}
	report := invoke(t, "diagnose", map[string]string{"path": path}, true)["report"].(string)
	if !strings.Contains(report, "(RU)") || strings.Contains(report, "secret-placeholder") {
		t.Error("wrong report")
	}
	invoke(t, "diagnose", map[string]string{"path": path + ".missing"}, false)
	if err := runCLI(t.Context(), []string{"--antigravity-log", path, "--lang", "ru"}, strings.NewReader("")); err != nil {
		t.Fatal(err)
	}
	if err := runCLI(t.Context(), []string{"--antigravity-log", path, "--scan"}, strings.NewReader("")); err == nil {
		t.Error("unexpected network operation")
	}
}

func TestTunnelAddressFamilies(t *testing.T) {
	acct := testAccount(t)
	v6 := false
	filtered, err := tunnelAccount(acct, &v6, 1280)
	if err != nil || filtered.IPv6 != "" || acct.IPv6 == "" {
		t.Error("wrong address family")
	}
	v6 = true
	if _, err := tunnelAccount(filtered, &v6, 1280); err == nil {
		t.Error("missing v6")
	}
	if _, err := tunnelAccount(acct, &v6, 1200); err == nil {
		t.Error("invalid v6 MTU")
	}
	if orig, err := tunnelAccount(acct, nil, 1280); err != nil || orig.IPv6 != acct.IPv6 {
		t.Error("legacy API")
	}
}

func TestEndpointPromptNeedsExplicitAction(t *testing.T) {
	for _, input := range []string{"\n", " \n", " \t"} {
		if _, err := promptEndpointAction(newPrompter(t.Context(), strings.NewReader(input))); err == nil {
			t.Error("blank consent")
		}
	}
	if ep, err := promptEndpointAction(newPrompter(t.Context(), strings.NewReader("s\n"))); ep != "" || err != nil {
		t.Error("explicit action rejected")
	}
}
