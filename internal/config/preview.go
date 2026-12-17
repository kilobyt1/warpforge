package config

import (
	"errors"
	"strings"

	"warpforge/internal/warp"
)

// ValidatePreview checks the required keys without rewriting the edited text.
// Leave client-specific options, comments and line endings untouched.
func ValidatePreview(text string) error {
	if strings.ContainsRune(text, '\x00') {
		return errors.New("unexpected NUL in configuration")
	}
	var section string
	var haveInterface, privateKey, peerKey, sharedKey bool
	for line := range strings.SplitSeq(strings.TrimPrefix(text, "\uFEFF"), "\n") {
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			if section == "[peer]" && !peerKey {
				return errors.New("missing peer public key")
			}
			section = strings.ToLower(line)
			switch section {
			case "[interface]":
				if haveInterface {
					return errors.New("duplicate interface section")
				}
				haveInterface = true
			case "[peer]":
				peerKey = false
				sharedKey = false
			}
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "privatekey":
			if section != "[interface]" || privateKey || warp.ValidateKey(strings.TrimSpace(value)) != nil {
				return errors.New("invalid or duplicate interface private key")
			}
			privateKey = true
		case "publickey":
			if section != "[peer]" || peerKey || warp.ValidateKey(strings.TrimSpace(value)) != nil {
				return errors.New("invalid or duplicate peer public key")
			}
			peerKey = true
		case "presharedkey":
			if section != "[peer]" || sharedKey || warp.ValidateKey(strings.TrimSpace(value)) != nil {
				return errors.New("invalid or duplicate preshared key")
			}
			sharedKey = true
		}
	}
	if !privateKey || !peerKey {
		return errors.New("edited configuration requires an interface private key and a peer public key")
	}
	return nil
}
