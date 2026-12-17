package i18n

import (
	"os"
	"strings"
)

// Lang represents the active UI/CLI language.
type Lang string

const (
	Ru Lang = "ru"
	En Lang = "en"
)

// Detect resolves language from explicit flag ("ru", "en", "auto") or environment.
func Detect(flagVal string) Lang {
	switch strings.ToLower(strings.TrimSpace(flagVal)) {
	case "ru":
		return Ru
	case "en":
		return En
	}
	for _, env := range []string{"WARPFORGE_LANG", "LC_ALL", "LANG"} {
		if v := strings.ToLower(os.Getenv(env)); v != "" {
			if strings.HasPrefix(v, "ru") {
				return Ru
			}
			if strings.HasPrefix(v, "en") {
				return En
			}
		}
	}
	return systemDefault()
}

// T picks the Russian or English string for the active language.
func T(lang Lang, ru, en string) string {
	if lang == Ru {
		return ru
	}
	return en
}
