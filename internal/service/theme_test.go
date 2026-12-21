package service_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/edgar4/inkless/internal/service"
)

func TestTheme(t *testing.T) {
	s, _ := newService(t, &flakyMailer{})
	ctx := context.Background()
	png := []byte("\x89PNG\r\n\x1a\n" + strings.Repeat("x", 32))
	svg := []byte(`<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"/>`)
	zero := 0
	rejected := func(name string, a service.ApplicationSettings, want string) {
		t.Helper()
		a.Name = "Synthetic"
		var se *service.Error
		if _, err := s.CreateApplication(ctx, &a); !errors.As(err, &se) || !strings.Contains(se.Message, want) {
			t.Errorf("%s: got %v, want %q", name, err, want)
		}
	}
	rejected("color", service.ApplicationSettings{Theme: service.Theme{Text: "black"}}, "#rrggbb")
	rejected("radius", service.ApplicationSettings{Theme: service.Theme{Radius: &[]int{40}[0]}}, "radius")
	rejected("font", service.ApplicationSettings{Theme: service.Theme{Font: "Inter; } body { display: none"}}, "font family")
	rejected("logo type", service.ApplicationSettings{Theme: service.Theme{Logo: []byte("not an image")}}, "PNG")
	rejected("logo size", service.ApplicationSettings{Theme: service.Theme{Logo: append(png, make([]byte, service.MaxLogoSize)...)}}, "at most")
	rejected("text contrast", service.ApplicationSettings{Theme: service.Theme{Text: "#cccccc"}}, "text on surface")
	rejected("dark text on dark background", service.ApplicationSettings{Theme: service.Theme{Background: "#111111"}}, "text on background")
	rejected("pale brand", service.ApplicationSettings{BrandColor: "#ffee99"}, "brand color")

	c, err := s.CreateApplication(ctx, &service.ApplicationSettings{Name: "Synthetic", BrandColor: "#2d6a4f", Theme: service.Theme{
		Font: "Source Sans 3, Helvetica Neue", Radius: &zero, Logo: svg, HidePoweredBy: true,
	}})
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.Branding(ctx, c.ApplicationID)
	if err != nil {
		t.Fatal(err)
	}
	if b.AppName != "Synthetic" || b.BrandColor != "#2d6a4f" || b.Theme.RadiusOrDefault() != 0 || !bytes.Equal(b.Theme.Logo, svg) ||
		!b.Theme.HidePoweredBy || len(b.Theme.FontFamilies()) != 2 || service.LogoType(b.Theme.Logo) != "image/svg+xml" {
		t.Fatalf("stored theme: %+v", b)
	}

	dark := func(a *service.ApplicationSettings) {
		a.Theme.Background, a.Theme.Surface, a.Theme.Text, a.BrandColor = "#0f1115", "#181b21", "#e8eaed", "#7cc4ff"
	}
	if err = s.UpdateApplication(ctx, c.ApplicationID, dark); err != nil {
		t.Fatalf("dark theme: %v", err)
	}
	if err = s.UpdateApplication(ctx, c.ApplicationID, func(a *service.ApplicationSettings) { a.Theme.Surface = "#ffffff" }); err == nil {
		t.Fatal("light text on a white surface was accepted")
	}
	if err = s.UpdateApplication(ctx, c.ApplicationID, func(a *service.ApplicationSettings) { a.Theme = service.Theme{}; a.BrandColor = "" }); err != nil {
		t.Fatal(err)
	}
	if b, err = s.Branding(ctx, c.ApplicationID); err != nil || b.Theme.Logo != nil || b.Theme.RadiusOrDefault() != service.DefaultRadius {
		t.Fatalf("reset to defaults: %+v %v", b, err)
	}
}

func TestContrast(t *testing.T) {
	if r := service.Contrast("#000000", "#ffffff"); r < 20.9 || r > 21.1 {
		t.Fatalf("black on white: %v", r)
	}
	if r := service.Contrast(service.DefaultText, service.DefaultBackground); r < 4.5 {
		t.Fatalf("default text contrast: %v", r)
	}
}
