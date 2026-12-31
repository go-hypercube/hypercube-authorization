package main

import (
	"fmt"
	"strconv"

	"github.com/go-hypercube/go-hypercube/config"
	"github.com/go-hypercube/go-hypercube/job/payload"
)

// payloadOptions derives persistent notification-job keys from the application masters.
func payloadOptions(c config.Config) (*payload.Protector, error) {
	if c == nil {
		return payload.New(payload.Options{})
	}
	require := false
	if raw, ok := c.Lookup("JOB_PAYLOAD_REQUIRE_ALL"); ok {
		v, e := strconv.ParseBool(raw)
		if e != nil {
			return nil, fmt.Errorf("JOB_PAYLOAD_REQUIRE_ALL: %w", payload.ErrInvalidOptions)
		}
		require = v
	}
	ring, e := config.AppKeys(c)
	if e != nil {
		return nil, e
	}
	keys, e := ring.Derive("job-payload")
	if e != nil {
		return nil, e
	}
	return payload.FromKeys(keys, require)
}
