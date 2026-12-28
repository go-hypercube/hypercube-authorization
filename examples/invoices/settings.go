package main

import (
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/go-hypercube/go-hypercube/config"
	"github.com/go-hypercube/go-hypercube/ratelimiter"
	auth "github.com/go-hypercube/hypercube-auth"
)

// authOptions reads only AUTH_* settings and never enables a provider
// merely because a secret happens to be present.
func authOptions(c config.Config) (auth.Options, error) {
	o := auth.DefaultOptions()
	for key, dst := range map[string]*bool{"EMAIL": &o.Email, "PHONE": &o.Phone, "REGISTRATION": &o.Registration, "WEB": &o.Web, "API": &o.API, "UI": &o.UI} {
		if v, ok := c.Lookup("AUTH_" + key); ok {
			b, e := strconv.ParseBool(v)
			if e != nil {
				return o, fmt.Errorf("AUTH_%s: %w", key, e)
			}
			*dst = b
		}
	}
	for key, dst := range map[string]*string{"ISSUER": &o.Issuer, "BASE_URL": &o.BaseURL, "WEB_PREFIX": &o.WebPrefix, "API_PREFIX": &o.APIPrefix, "LOGIN_REDIRECT": &o.LoginRedirect, "ACTIVE_KEY": &o.ActiveKey} {
		if v, ok := c.Lookup("AUTH_" + key); ok {
			*dst = v
		}
	}
	if v, ok := c.Lookup("AUTH_MFA"); ok {
		o.MFA = auth.MFAMode(v)
	}
	for key, dst := range map[string]*time.Duration{"SESSION_LIFETIME": &o.SessionLifetime, "REMEMBER_LIFETIME": &o.RememberLifetime, "ACCESS_LIFETIME": &o.AccessLifetime, "REFRESH_LIFETIME": &o.RefreshLifetime, "CHALLENGE_LIFETIME": &o.ChallengeLifetime, "RECENT_LIFETIME": &o.RecentLifetime, "RESEND_COOLDOWN": &o.ResendCooldown} {
		if v, ok := c.Lookup("AUTH_" + key); ok {
			d, e := time.ParseDuration(v)
			if e != nil {
				return o, e
			}
			*dst = d
		}
	}
	for key, dst := range map[string]*int{"CHALLENGE_ATTEMPTS": &o.ChallengeAttempts, "HASH_CONCURRENCY": &o.HashConcurrency} {
		if v, ok := c.Lookup("AUTH_" + key); ok {
			n, e := strconv.Atoi(v)
			if e != nil {
				return o, e
			}
			*dst = n
		}
	}
	if err := readRateLimitConfig(&o, c); err != nil {
		return o, err
	}
	o.Keys = map[string][]byte{}
	if v, ok := c.Lookup("AUTH_KEYS"); ok {
		for _, item := range strings.Split(v, ",") {
			id, value, ok := strings.Cut(strings.TrimSpace(item), ":")
			if !ok {
				return o, fmt.Errorf("AUTH_KEYS: expected id:base64")
			}
			key, e := base64.StdEncoding.DecodeString(value)
			if e != nil {
				return o, e
			}
			o.Keys[id] = key
		}
	}
	if o.ActiveKey == "" && len(o.Keys) == 1 {
		for id := range o.Keys {
			o.ActiveKey = id
		}
	}
	lookup := func(k string) string { v, _ := c.Lookup("AUTH_" + k); return v }
	enabled := map[string]bool{}
	for _, name := range []string{"GOOGLE", "APPLE", "OIDC"} {
		if value, ok := c.Lookup("AUTH_" + name + "_ENABLED"); ok {
			flag, e := strconv.ParseBool(value)
			if e != nil {
				return o, fmt.Errorf("AUTH_%s_ENABLED: %w", name, e)
			}
			enabled[name] = flag
		}
	}
	if lookup("MOBILE_REDIRECTS") != "" {
		o.MobileRedirects = strings.Split(lookup("MOBILE_REDIRECTS"), ",")
	}
	if enabled["GOOGLE"] {
		o.Providers["google"] = auth.Google(lookup("GOOGLE_CLIENT_ID"), lookup("GOOGLE_CLIENT_SECRET"), splitNonempty(lookup("GOOGLE_NATIVE_CLIENT_IDS"))...)
	}
	if enabled["APPLE"] {
		p, e := auth.Apple(auth.AppleOptions{ClientID: lookup("APPLE_CLIENT_ID"), TeamID: lookup("APPLE_TEAM_ID"), KeyID: lookup("APPLE_KEY_ID"), PrivateKey: []byte(lookup("APPLE_PRIVATE_KEY")), NativeClientIDs: splitNonempty(lookup("APPLE_NATIVE_CLIENT_IDS"))})
		if e != nil {
			return o, e
		}
		o.Providers["apple"] = p
	}
	if enabled["OIDC"] {
		o.Providers["oidc"] = &auth.OIDC{Issuer: lookup("OIDC_ISSUER"), ClientID: lookup("OIDC_CLIENT_ID"), ClientSecret: lookup("OIDC_CLIENT_SECRET")}
	}
	return o, nil
}

// splitNonempty splits a comma-separated setting without producing an empty entry.
func splitNonempty(v string) []string {
	if v == "" {
		return nil
	}
	return strings.Split(v, ",")
}

// readRateLimitConfig applies explicitly configured policy fields over the
// defaults and validates every rule before any backend can be constructed.
func readRateLimitConfig(o *auth.Options, c config.Config) error {
	for _, rule := range []struct {
		// prefix identifies the policy's AUTH_* configuration group.
		prefix string
		// policy receives the normalized algorithm, allowance, period, and burst.
		policy *ratelimiter.Policy
	}{
		{"AUTH_IP_RATE", &o.IPRateLimit},
		{"AUTH_IDENTIFIER_RATE", &o.IdentifierRateLimit},
		{"AUTH_MFA_ENROLL_RATE", &o.MFAEnrollmentRateLimit},
	} {
		if value, ok := c.Lookup(rule.prefix + "_ALGORITHM"); ok {
			rule.policy.Algorithm = ratelimiter.Algorithm(value)
		}
		for _, field := range []struct {
			// suffix names an integral policy setting.
			suffix string
			// destination receives a parsed whole number.
			destination *int64
		}{{"LIMIT", &rule.policy.Limit}, {"BURST", &rule.policy.Burst}} {
			key := rule.prefix + "_" + field.suffix
			if value, ok := c.Lookup(key); ok {
				number, err := strconv.ParseInt(value, 10, 64)
				if err != nil {
					return fmt.Errorf("%s: %w", key, err)
				}
				*field.destination = number
			}
		}
		if value, ok := c.Lookup(rule.prefix + "_PERIOD"); ok {
			period, err := time.ParseDuration(value)
			if err != nil {
				return fmt.Errorf("%s_PERIOD: %w", rule.prefix, err)
			}
			rule.policy.Period = period
		}
		policy, err := rule.policy.Normalize()
		if err != nil {
			return fmt.Errorf("%s policy: %w", rule.prefix, err)
		}
		*rule.policy = policy
	}
	return nil
}
