package main

import (
	"fmt"
	"strconv"
	"time"

	netmail "net/mail"

	"github.com/go-hypercube/go-hypercube/config"
	mail "github.com/go-hypercube/hypercube-mail"
)

// mailOptions reads MAIL_* options and constructs SMTP without connecting.
// MAIL_FROM and MAIL_SMTP_ADDRESS are required. TLS roots and template filesystems
// are configured through typed options. No AUTH_* settings are read.
func mailOptions(c config.Config) (mail.Options, error) {
	o := mail.DefaultOptions()
	if c == nil {
		return o, fmt.Errorf("%w: configuration required", mail.ErrInvalidOptions)
	}
	if err := config.Require(c, "MAIL_FROM", "MAIL_SMTP_ADDRESS"); err != nil {
		return o, fmt.Errorf("%w: %w", mail.ErrInvalidOptions, err)
	}
	from, err := netmail.ParseAddress(c.ReadString("MAIL_FROM"))
	if err != nil {
		return o, fmt.Errorf("%w: MAIL_FROM", mail.ErrInvalidOptions)
	}
	o.From = *from
	if value, ok := c.Lookup("MAIL_TIMEOUT"); ok {
		d, err := time.ParseDuration(value)
		if err != nil || d <= 0 {
			return o, fmt.Errorf("%w: MAIL_TIMEOUT must be a positive duration", mail.ErrInvalidOptions)
		}
		o.Timeout = d
	}
	smtpOptions := mail.SMTPOptions{Address: c.ReadString("MAIL_SMTP_ADDRESS"), Username: c.ReadString("MAIL_SMTP_USERNAME"), Password: c.ReadString("MAIL_SMTP_PASSWORD"), Timeout: o.Timeout}
	if value, ok := c.Lookup("MAIL_SMTP_IMPLICIT_TLS"); ok {
		b, err := strconv.ParseBool(value)
		if err != nil {
			return o, fmt.Errorf("%w: MAIL_SMTP_IMPLICIT_TLS", mail.ErrInvalidOptions)
		}
		smtpOptions.ImplicitTLS = b
	}
	if value, ok := c.Lookup("MAIL_MAX_MESSAGE_BYTES"); ok {
		n, err := strconv.ParseInt(value, 10, 64)
		if err != nil || n <= 0 {
			return o, fmt.Errorf("%w: MAIL_MAX_MESSAGE_BYTES must be positive", mail.ErrInvalidOptions)
		}
		smtpOptions.MaxMessageBytes = n
	}
	sender, err := mail.NewSMTP(smtpOptions)
	if err != nil {
		return o, fmt.Errorf("MAIL_SMTP_ADDRESS: %w", err)
	}
	o.Transport = sender
	return o, nil
}
