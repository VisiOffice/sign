package orgs

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"image/jpeg"
	"image/png"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	pngDataPrefix  = "data:image/png;base64,"
	jpegDataPrefix = "data:image/jpeg;base64,"
)

func cleanName(s string) (string, error) {
	cleaned := strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s))
	if cleaned == "" {
		return "", errors.New("name cannot be empty")
	}
	if utf8.RuneCountInString(cleaned) > MaxNameRunes {
		return "", fmt.Errorf("name must be at most %d characters", MaxNameRunes)
	}
	return cleaned, nil
}

// validateBrandColor accepts an empty string (unset) or a 6-digit hex colour #rrggbb,
// returning the normalised lower-case form.
func validateBrandColor(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	if len(s) != 7 || s[0] != '#' {
		return "", errors.New("brand colour must be a #rrggbb hex value")
	}
	for i := 1; i < 7; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return "", errors.New("brand colour must be a #rrggbb hex value")
		}
	}
	return strings.ToLower(s), nil
}

// validateLogoDataURL verifies that s is a base64 PNG or JPEG data URL whose decoded
// image is at most MaxLogoBytes (200 KiB), has sane dimensions, and decodes cleanly
// as the declared image format.
func validateLogoDataURL(s string) (string, error) {
	var (
		prefix string
		isPNG  bool
	)
	switch {
	case strings.HasPrefix(s, pngDataPrefix):
		prefix = pngDataPrefix
		isPNG = true
	case strings.HasPrefix(s, jpegDataPrefix):
		prefix = jpegDataPrefix
	default:
		return "", errors.New("logo must be a base64 PNG or JPEG data URL")
	}

	b64 := s[len(prefix):]
	if b64 == "" {
		return "", errors.New("logo data URL is empty")
	}
	// Reject embedded whitespace so stored data URLs stay canonical and bounded.
	if strings.ContainsAny(b64, " \t\r\n") {
		return "", errors.New("logo data URL must not contain whitespace")
	}
	// Quick upper bound before allocating the decode buffer.
	if len(b64) > base64.StdEncoding.EncodedLen(MaxLogoBytes) {
		return "", fmt.Errorf("logo must be at most %d KB", MaxLogoBytes/1024)
	}

	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", errors.New("logo data URL has invalid base64 encoding")
	}
	if len(raw) == 0 {
		return "", errors.New("logo image is empty")
	}
	if len(raw) > MaxLogoBytes {
		return "", fmt.Errorf("logo must be at most %d KB", MaxLogoBytes/1024)
	}

	if isPNG {
		cfg, err := png.DecodeConfig(bytes.NewReader(raw))
		if err != nil {
			return "", errors.New("logo is not a valid PNG image")
		}
		if cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width > maxLogoDimension || cfg.Height > maxLogoDimension {
			return "", fmt.Errorf("logo dimensions must be between 1 and %d pixels", maxLogoDimension)
		}
		if _, err := png.Decode(bytes.NewReader(raw)); err != nil {
			return "", errors.New("logo is not a valid PNG image")
		}
	} else {
		cfg, err := jpeg.DecodeConfig(bytes.NewReader(raw))
		if err != nil {
			return "", errors.New("logo is not a valid JPEG image")
		}
		if cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width > maxLogoDimension || cfg.Height > maxLogoDimension {
			return "", fmt.Errorf("logo dimensions must be between 1 and %d pixels", maxLogoDimension)
		}
		if _, err := jpeg.Decode(bytes.NewReader(raw)); err != nil {
			return "", errors.New("logo is not a valid JPEG image")
		}
	}

	return prefix + base64.StdEncoding.EncodeToString(raw), nil
}
