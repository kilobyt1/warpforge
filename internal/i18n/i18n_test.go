package i18n

import "testing"

func TestLanguagePriority(t *testing.T) {
	for _, key := range []string{"LANG", "LC_ALL", "WARPFORGE_LANG"} {
		t.Setenv(key, "")
	}
	if d := Detect("auto"); d != Ru && d != En {
		t.Error(d)
	}
	t.Setenv("LANG", "ru_RU.UTF-8")
	if Detect("") != Ru {
		t.Error("locale")
	}
	t.Setenv("LC_ALL", "en-US")
	if Detect("auto") != En {
		t.Error("LC_ALL")
	}
	t.Setenv("WARPFORGE_LANG", "RU")
	if Detect("") != Ru || Detect("en") != En || Detect(" ru ") != Ru {
		t.Error("explicit overrides")
	}
	if T(Ru, "да", "yes") != "да" || T(En, "да", "yes") != "yes" {
		t.Error("translation")
	}
}
