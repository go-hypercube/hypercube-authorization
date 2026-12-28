package main

import (
	"encoding/base64"
	"fmt"
	"strconv"
	"time"

	"github.com/go-hypercube/go-hypercube/config"
	"github.com/go-hypercube/go-hypercube/web"
)

// httpOptions overlays HTTP_* and SESSION_* settings and APP_KEY onto
// DefaultOptions. Durations use time.ParseDuration syntax; APP_KEY is base64 encoded.
// Malformed values return an error naming the setting. Missing settings keep their
// defaults. Preparation validates positive limits, timeouts, and browser-only
// requirements, including a decoded 32-byte APP_KEY.
func httpOptions(c config.Config) (web.Options, error) {
	o := web.DefaultOptions()
	strings := map[string]*string{"HTTP_ADDR": &o.Address, "SESSION_COOKIE": &o.SessionCookie}
	for key, dst := range strings {
		if v, ok := c.Lookup(key); ok {
			*dst = v
		}
	}
	durations := map[string]*time.Duration{"HTTP_READ_HEADER_TIMEOUT": &o.ReadHeaderTimeout, "HTTP_READ_TIMEOUT": &o.ReadTimeout, "HTTP_WRITE_TIMEOUT": &o.WriteTimeout, "HTTP_IDLE_TIMEOUT": &o.IdleTimeout, "HTTP_SHUTDOWN_TIMEOUT": &o.ShutdownTimeout}
	for key, dst := range durations {
		if v, ok := c.Lookup(key); ok {
			d, err := time.ParseDuration(v)
			if err != nil {
				return o, fmt.Errorf("%s: %w", key, err)
			}
			*dst = d
		}
	}
	if v, ok := c.Lookup("HTTP_MAX_BODY_BYTES"); ok {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return o, fmt.Errorf("HTTP_MAX_BODY_BYTES: %w", err)
		}
		o.MaxBodyBytes = n
	}
	if v, ok := c.Lookup("HTTP_DEVELOPMENT"); ok {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return o, fmt.Errorf("HTTP_DEVELOPMENT: %w", err)
		}
		o.Development = b
	}
	if v, ok := c.Lookup("APP_KEY"); ok {
		key, err := base64.StdEncoding.DecodeString(v)
		if err != nil {
			return o, fmt.Errorf("APP_KEY: %w", err)
		}
		o.CSRFKey = key
	}
	return o, nil
}
