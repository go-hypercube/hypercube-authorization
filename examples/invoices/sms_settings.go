package main

import (
	"fmt"
	"time"

	"github.com/go-hypercube/go-hypercube/config"
	sms "github.com/go-hypercube/hypercube-sms"
)

// smsOptions reads only SMS_* settings and constructs Twilio without I/O.
// It requires SMS_FROM, SMS_TWILIO_ACCOUNT_SID, and SMS_TWILIO_AUTH_TOKEN.
// SMS_TIMEOUT defaults to ten seconds; a present value must be positive.
// Client injection uses typed sms.TwilioOptions, rather than environment configuration.
func smsOptions(c config.Config) (sms.Options, error) {
	o := sms.DefaultOptions()
	if c == nil {
		return o, fmt.Errorf("%w: configuration required", sms.ErrInvalidOptions)
	}
	if err := config.Require(c, "SMS_FROM", "SMS_TWILIO_ACCOUNT_SID", "SMS_TWILIO_AUTH_TOKEN"); err != nil {
		return o, fmt.Errorf("%w: %w", sms.ErrInvalidOptions, err)
	}
	o.From = c.ReadString("SMS_FROM")
	if raw, ok := c.Lookup("SMS_TIMEOUT"); ok {
		d, err := time.ParseDuration(raw)
		if err != nil || d <= 0 {
			return o, fmt.Errorf("%w: SMS_TIMEOUT: %w", sms.ErrInvalidOptions, config.ErrInvalidValue)
		}
		o.Timeout = d
	}
	transport, err := sms.NewTwilio(sms.TwilioOptions{AccountSID: c.ReadString("SMS_TWILIO_ACCOUNT_SID"), AuthToken: c.ReadString("SMS_TWILIO_AUTH_TOKEN"), Timeout: o.Timeout})
	if err != nil {
		return o, err
	}
	o.Transport = transport
	return o, nil
}
