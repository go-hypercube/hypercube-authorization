package authorization

import (
	"context"
	"io"
	"log/slog"
	"testing"

	"github.com/go-hypercube/go-hypercube/app"
	"github.com/go-hypercube/go-hypercube/event"
	"github.com/go-hypercube/go-hypercube/inspect"
)

// TestInspectorAuthorizationDecisions verifies denied permission checks remain denied and observable.
func TestInspectorAuthorizationDecisions(t *testing.T) {
	i, err := inspect.New(inspect.Options{Redactor: func(_ context.Context, _, v string) (string, error) { return v, nil }})
	if err != nil {
		t.Fatal(err)
	}
	a, err := app.New(&app.Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	if err := RegisterInspector(i); err != nil {
		t.Fatal(err)
	}
	if err := i.Attach(a); err != nil {
		t.Fatal(err)
	}
	f := newFixture(t, func(o *Options) { o.Events = a.Events() })
	ctx := event.StartActivity(t.Context())
	allowed, err := f.service.Can(ctx, "alice", "unknown.permission")
	if err != nil || allowed {
		t.Fatalf("decision changed %v %v", allowed, err)
	}
	if err := a.Shutdown(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := i.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	p, err := i.Store().List(t.Context(), inspect.Query{Category: "authorization", Related: event.ActivityFrom(ctx).RootID})
	if err != nil || len(p.Entries) != 1 || p.Entries[0].Data["allowed"] != "false" {
		t.Fatalf("%+v %v", p, err)
	}
}
