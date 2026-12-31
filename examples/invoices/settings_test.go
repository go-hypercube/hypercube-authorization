package main

import (
	"testing"
	"time"

	"github.com/go-hypercube/go-hypercube/config"
)

// TestAuthSettings maps example conventions and rejects invalid policy input.
func TestAuthSettings(t *testing.T) {
	c, err := config.NewEnvConfigFromString("APP_KEY=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAUTH_EMAIL=false\nAUTH_SESSION_LIFETIME=3h\nAUTH_IP_RATE_LIMIT=9")
	if err != nil {
		t.Fatal(err)
	}
	o, err := authOptions(c)
	if err != nil || o.Email || o.SessionLifetime != 3*time.Hour || o.IPRateLimit.Limit != 9 {
		t.Fatal(o, err)
	}
	for _, value := range []string{"AUTH_EMAIL=bad", "AUTH_SESSION_LIFETIME=bad", "AUTH_IP_RATE_LIMIT=-1", "AUTH_IP_RATE_PERIOD=0s", "APP_KEY=invalid"} {
		c, err = config.NewEnvConfigFromString(value)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = authOptions(c); err == nil {
			t.Fatal("accepted invalid example setting")
		}
	}
}

// TestHTTPSettings maps the example browser key and validates parsing errors.
func TestHTTPSettings(t *testing.T) {
	c, err := config.NewEnvConfigFromString("HTTP_ADDR=localhost:9090\nAPP_KEY=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	if err != nil {
		t.Fatal(err)
	}
	o, err := httpOptions(c)
	if err != nil || o.Address != "localhost:9090" || !o.CSRFKeys.Valid() {
		t.Fatal(o, err)
	}
	for _, value := range []string{"HTTP_READ_TIMEOUT=bad", "APP_KEY=bad!", "HTTP_MAX_BODY_BYTES=bad", "HTTP_DEVELOPMENT=bad"} {
		c, err = config.NewEnvConfigFromString(value)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = httpOptions(c); err == nil {
			t.Fatal("accepted malformed HTTP setting")
		}
	}
}
