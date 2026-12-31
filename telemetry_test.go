package authorization

import (
	"context"
	"sync"
	"testing"

	"github.com/go-hypercube/go-hypercube/observe"
)

// telemetryKey isolates test span metadata from application values.
type (
	telemetryKey struct{}
	// telemetryRecord retains only the public scalar operation and result.
	telemetryRecord struct {
		operation observe.Operation
		result    observe.Result
	}
	// telemetryRecorder is a synchronous concurrent-safe instrumentation fixture.
	telemetryRecorder struct {
		mu      sync.Mutex
		records []telemetryRecord
	}
	// telemetryScope associates a terminal result with its starting operation.
	telemetryScope struct {
		recorder  *telemetryRecorder
		operation observe.Operation
	}
)

// Start returns a descendant context carrying observable span metadata.
func (r *telemetryRecorder) Start(ctx context.Context, op observe.Operation) (context.Context, observe.Scope) {
	return context.WithValue(ctx, telemetryKey{}, op.Name), &telemetryScope{r, op}
}

// Inject supplies a fixed trace context without application data.
func (*telemetryRecorder) Inject(_ context.Context, carrier map[string]string) {
	carrier["traceparent"] = "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01"
}

// Extract marks incoming propagated context for handler assertions.
func (*telemetryRecorder) Extract(ctx context.Context, carrier map[string]string) context.Context {
	return context.WithValue(ctx, telemetryKey{}, carrier["traceparent"])
}

// Event deliberately ignores intermediate metadata in this fixture.
func (*telemetryScope) Event(observe.Stage) {}

// End appends one detached terminal result.
func (s *telemetryScope) End(result observe.Result) {
	s.recorder.mu.Lock()
	defer s.recorder.mu.Unlock()
	s.recorder.records = append(s.recorder.records, telemetryRecord{s.operation, result})
}

// assertOutcome finds a terminal scope and validates fixed classifications.
func (r *telemetryRecorder) assertOutcome(t *testing.T, name, outcome string) {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, record := range r.records {
		if record.operation.Name == name && record.result.Outcome == outcome {
			return
		}
	}
	t.Fatalf("missing %s/%s in %+v", name, outcome, r.records)
}

// TestTelemetryAuthorizationDecision distinguishes denial from infrastructure errors.
func TestTelemetryAuthorizationDecision(t *testing.T) {
	r := &telemetryRecorder{}
	f := newFixture(t, func(o *Options) { o.Instrumentation = r })
	if yes, err := f.service.Can(t.Context(), "alice", "private.permission"); err != nil || yes {
		t.Fatal(yes, err)
	}
	r.assertOutcome(t, "Can", "rejected")
	if _, err := f.service.CreateRole(t.Context(), "telemetry-role", ""); err != nil {
		t.Fatal(err)
	}
	r.assertOutcome(t, "CreateRole", "success")
}

// hostileTelemetryError verifies telemetry does not trust custom error matchers.
type hostileTelemetryError struct{}

// Error returns a private message that must never become an attribute.
func (hostileTelemetryError) Error() string { return "private cause" }

// Is simulates an application error matcher that panics.
func (hostileTelemetryError) Is(error) bool { panic("private matcher") }

// TestTelemetryClassificationIsolation preserves errors even if their matcher panics.
func TestTelemetryClassificationIsolation(t *testing.T) {
	r := &telemetryRecorder{}
	s := &Service{options: Options{Instrumentation: r}}
	_, finish := s.beginTelemetry(t.Context(), "test")
	var result error = hostileTelemetryError{}
	func() { defer finish(&result, nil) }()
	r.assertOutcome(t, "test", "error")
	if _, ok := result.(hostileTelemetryError); !ok {
		t.Fatal("telemetry changed result")
	}
}
