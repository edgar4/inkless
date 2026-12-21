package service

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/edgar4/inkless/storage"
)

// Default look of the signing pages.
const (
	DefaultBrand      = "#1f4e79"
	DefaultBackground = "#f4f5f7"
	DefaultSurface    = "#ffffff"
	DefaultText       = "#1b1b1b"
	DefaultRadius     = 8
	MaxLogoSize       = 64 << 10
)

// Theme is the look of an application's signing pages. Empty fields use the
// defaults.
type Theme struct {
	Background string `json:"background,omitempty"`
	Surface    string `json:"surface,omitempty"`
	Text       string `json:"text,omitempty"`
	// Font is a comma-separated list of font family names, tried in order
	// before the default system fonts.
	Font   string `json:"font,omitempty"`
	Radius *int   `json:"radius,omitempty"`
	// Logo is a PNG, JPEG, WebP or SVG image shown in the page header.
	Logo []byte `json:"logo,omitempty"`
	// HidePoweredBy removes the "Secured by Inkless" line.
	HidePoweredBy bool `json:"hide_powered_by,omitempty"`
}

// Colors are the resolved colors of the signing pages.
type Colors struct{ Brand, Background, Surface, Text string }

// ThemeColors fills in the default for each unset color.
func ThemeColors(brand string, t *Theme) Colors {
	or := func(v, def string) string {
		if v == "" {
			return def
		}
		return v
	}
	return Colors{or(brand, DefaultBrand), or(t.Background, DefaultBackground), or(t.Surface, DefaultSurface), or(t.Text, DefaultText)}
}

// RadiusOrDefault returns the corner radius in pixels.
func (t *Theme) RadiusOrDefault() int {
	if t.Radius == nil {
		return DefaultRadius
	}
	return *t.Radius
}

var fontFamily = regexp.MustCompile(`^[A-Za-z0-9 -]{1,60}$`)

// FontFamilies splits Font into its family names.
func (t *Theme) FontFamilies() []string {
	if t.Font == "" {
		return nil
	}
	fs := strings.Split(t.Font, ",")
	for i := range fs {
		fs[i] = strings.TrimSpace(fs[i])
	}
	return fs
}

// LogoType is the media type of the logo, or "" if it is not a supported
// image.
func LogoType(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	switch ct := http.DetectContentType(b); ct {
	case "image/png", "image/jpeg", "image/webp":
		return ct
	}
	if bytes.Contains(b[:min(len(b), 1024)], []byte("<svg")) {
		return "image/svg+xml"
	}
	return ""
}

func (t *Theme) validate() error {
	for _, c := range []string{t.Background, t.Surface, t.Text} {
		if c != "" && !brandColor.MatchString(c) {
			return errf(422, "invalid_request", "theme colors must be #rrggbb")
		}
	}
	if t.Radius != nil && (*t.Radius < 0 || *t.Radius > 24) {
		return errf(422, "invalid_request", "corner radius must be 0-24 pixels")
	}
	fs := t.FontFamilies()
	if len(fs) > 5 {
		return errf(422, "invalid_request", "font may list at most 5 families")
	}
	for _, f := range fs {
		if !fontFamily.MatchString(f) {
			return errf(422, "invalid_request", "font family %q may use only letters, digits, spaces and hyphens", f)
		}
	}
	if len(t.Logo) > MaxLogoSize {
		return errf(422, "invalid_request", "logo must be at most %d KB", MaxLogoSize>>10)
	}
	if len(t.Logo) > 0 && LogoType(t.Logo) == "" {
		return errf(422, "invalid_request", "logo must be a PNG, JPEG, WebP or SVG image")
	}
	return nil
}

func checkContrast(c Colors) error {
	pairs := []struct {
		fg, bg, what string
		min          float64
	}{
		{c.Text, c.Surface, "text on surface", 4.5},
		{c.Text, c.Background, "text on background", 4.5},
		{c.Brand, c.Surface, "brand color on surface", 3},
	}
	for _, p := range pairs {
		if r := Contrast(p.fg, p.bg); r < p.min {
			return errf(422, "invalid_request", "%s contrast is %.1f:1, needs at least %.1f:1 to stay readable", p.what, r, p.min)
		}
	}
	return nil
}

// Contrast is the WCAG contrast ratio of two #rrggbb colors.
func Contrast(a, b string) float64 {
	la, lb := luminance(a), luminance(b)
	if la < lb {
		la, lb = lb, la
	}
	return (la + 0.05) / (lb + 0.05)
}

func luminance(hex string) float64 {
	v, _ := strconv.ParseUint(strings.TrimPrefix(hex, "#"), 16, 32)
	ch := func(shift uint) float64 {
		c := float64((v>>shift)&0xff) / 255
		if c <= 0.04045 {
			return c / 12.92
		}
		return math.Pow((c+0.055)/1.055, 2.4)
	}
	return 0.2126*ch(16) + 0.7152*ch(8) + 0.0722*ch(0)
}

func decodeTheme(b []byte) (Theme, error) {
	var t Theme
	if len(b) == 0 {
		return t, nil
	}
	if err := json.Unmarshal(b, &t); err != nil {
		return t, fmt.Errorf("decode theme: %w", err)
	}
	return t, nil
}

func encodeTheme(t *Theme) ([]byte, error) {
	b, err := json.Marshal(t)
	if err != nil {
		return nil, fmt.Errorf("encode theme: %w", err)
	}
	if string(b) == "{}" {
		return nil, nil
	}
	return b, nil
}

// Branding is what the signing pages need to look like the application.
type Branding struct {
	AppID, AppName, BrandColor string
	Theme                      Theme
}

// Branding loads an application's look.
func (s *Service) Branding(ctx context.Context, appID string) (*Branding, error) {
	var b *Branding
	err := s.tx(ctx, func(x storage.Tx) error {
		a, err := x.Application(ctx, appID)
		if err != nil {
			return err
		}
		b, err = branding(a)
		return err
	})
	return b, err
}

func branding(a *storage.Application) (*Branding, error) {
	t, err := decodeTheme(a.Theme)
	if err != nil {
		return nil, err
	}
	return &Branding{AppID: a.ID, AppName: a.Name, BrandColor: a.BrandColor, Theme: t}, nil
}
