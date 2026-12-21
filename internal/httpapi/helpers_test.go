package httpapi_test

import "github.com/edgar4/inkless/internal/service"

func appSettings() *service.ApplicationSettings {
	return &service.ApplicationSettings{Name: "Synthetic", AllowedOrigins: []string{"https://app.example.test"}}
}
