package warp

import (
	"strings"
	"testing"
)

func TestDefaultObfuscationProfiles(t *testing.T) {
	for _, profile := range []string{"quic", "dns", "sip", "raw", "none"} {
		obf, err := PresetObfuscationWithInput(VersionAWG30, profile, "example.org", true)
		if err != nil {
			t.Fatalf("profile %q failed: %v", profile, err)
		}
		if obf.Jc < 4 || obf.Jmin <= 0 || obf.Jmax <= obf.Jmin {
			t.Fatalf("invalid junk params for %q: %+v", profile, obf)
		}
		if profile == "none" && obf.I1 != "" {
			t.Fatalf("expected empty I1 for none profile, got %q", obf.I1)
		}
		if profile != "none" && !strings.Contains(obf.I1, "<b 0x") && !strings.Contains(obf.I1, "<r ") {
			t.Fatalf("expected CPS tags in I1 for %q, got %q", profile, obf.I1)
		}
		if obf.ContentPadding == "" || obf.RekeyAfterTime == "" || obf.MaxHandshakeAttempts == "" {
			t.Fatalf("expected randomized AWG 3.0 fields, got %+v", obf)
		}
	}

	s1, _, err := GenerateI1Pair("sip", "example.com")
	if err != nil {
		t.Fatal(err)
	}
	s2, _, err := GenerateI1Pair("sip", "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if s1 == s2 {
		t.Fatalf("expected randomized SIP I1 to differ across calls")
	}

	if _, err := DefaultObfuscation("invalid", false); err == nil {
		t.Fatal("expected error for unknown profile")
	}
}

func TestGenerateKeypair(t *testing.T) {
	priv, pub, err := GenerateKeypair()
	if err != nil {
		t.Fatalf("GenerateKeypair failed: %v", err)
	}
	if len(priv) != 44 || len(pub) != 44 || priv == pub {
		t.Fatal("unexpected base64 keypair lengths/values")
	}
}
