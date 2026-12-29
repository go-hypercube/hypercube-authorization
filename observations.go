package authorization

import (
	"context"
	"crypto/rand"
	"strings"
	"time"

	"github.com/go-hypercube/go-hypercube/event"
	"github.com/go-hypercube/go-hypercube/web"
)

// DecisionEvent describes a permission, role or resource-policy decision without resources.
type DecisionEvent struct {
	// Operation identifies this decision and elapsed execution time.
	event.Operation
	// UserID identifies the subject, requiring application redaction before retention.
	UserID string
	// Names contains a bounded set of permission or role names, never resource values.
	Names string
	// All distinguishes all-of from any-of checks.
	All bool
	// Allowed reports the unchanged allow/deny decision.
	Allowed bool
	// Truncated records omitted decision names.
	Truncated bool
}

// observeDecision publishes one detached result without changing authorization behavior.
func (s *Service) observeDecision(ctx context.Context, kind, user string, names []string, all bool, started time.Time, allowed bool, err error) {
	publishDecision(s.options.Events, ctx, kind, user, names, all, started, allowed, err)
}

// publishDecision admits bounded scalar metadata without storing resource objects.
func publishDecision(client *event.Client, ctx context.Context, kind, user string, names []string, all bool, started time.Time, allowed bool, err error) {
	if client == nil {
		return
	}
	e := DecisionEvent{Operation: event.Operation{ID: rand.Text(), Action: kind, Status: event.Completed, Duration: time.Since(started)}, UserID: user, All: all, Allowed: allowed}
	var bounded []string
	size := 0
	for _, name := range names {
		size += len(name)
		if len(bounded) >= 16 || size > 8192 {
			e.Truncated = true
			break
		}
		bounded = append(bounded, name)
	}
	e.Names = strings.Join(bounded, ", ")
	if err != nil {
		e.Status = event.Failed
		e.Error = err.Error()
	}
	_ = client.Publish(ctx, e)
}

// observePolicy publishes a policy result without retaining the authorized resource.
func observePolicy(c *web.Context, user string, started time.Time, err error) {
	publishDecision(c.Events(), c.Request.Context(), "policy", user, nil, false, started, err == nil, err)
}
