package main

import (
	"strconv"
	"time"

	"github.com/go-hypercube/go-hypercube/config"
	notification "github.com/go-hypercube/hypercube-notification"
)

// notificationOptions reads explicit NOTIFICATION_* values and preserves the supplied base.
func notificationOptions(c config.Config, o notification.Options) (notification.Options, error) {
	if c == nil {
		return o, notification.ErrInvalidOptions
	}
	for _, v := range []struct {
		key string
		dst *time.Duration
	}{{"NOTIFICATION_TIMEOUT", &o.Timeout}, {"NOTIFICATION_VISIBILITY_TIMEOUT", &o.Queue.VisibilityTimeout}} {
		if raw, ok := c.Lookup(v.key); ok {
			d, e := time.ParseDuration(raw)
			if e != nil || d <= 0 {
				return o, notification.ErrInvalidOptions
			}
			*v.dst = d
		}
	}
	if raw, ok := c.Lookup("NOTIFICATION_MAX_SNAPSHOT_BYTES"); ok {
		v, e := strconv.Atoi(raw)
		if e != nil || v <= 0 {
			return o, notification.ErrInvalidOptions
		}
		o.MaxSnapshotBytes = v
	}
	if raw, ok := c.Lookup("NOTIFICATION_QUEUE_ENABLED"); ok {
		v, e := strconv.ParseBool(raw)
		if e != nil {
			return o, notification.ErrInvalidOptions
		}
		o.Queue.Enabled = v
	}
	if raw, ok := c.Lookup("NOTIFICATION_QUEUE_NAME"); ok {
		if raw == "" {
			return o, notification.ErrInvalidOptions
		}
		o.Queue.QueueName = raw
	}
	_, err := notification.NewService(o)
	if err != nil {
		return o, err
	}
	return o, nil
}
