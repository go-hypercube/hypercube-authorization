package authorization

import (
	"context"
	"strconv"

	"github.com/go-hypercube/go-hypercube/inspect"
)

// RegisterInspector installs adapters for committed changes and safe decision metadata.
func RegisterInspector(i *inspect.Inspector) error {
	if err := inspect.Register(i, func(_ context.Context, e DecisionEvent) inspect.Observation {
		return inspect.Observation{ID: e.ID, Category: "authorization", Title: e.Action, Status: string(e.Status), Duration: e.Duration, Error: e.Error, Instant: true, Truncated: e.Truncated, Data: map[string]string{"user": e.UserID, "names": e.Names, "allowed": strconv.FormatBool(e.Allowed), "all": strconv.FormatBool(e.All)}}
	}); err != nil {
		return err
	}
	return inspect.Register(i, func(_ context.Context, e Event) inspect.Observation {
		return inspect.Observation{Category: "authorization", Title: e.Name, Status: "completed", Time: e.Time, Instant: true, Data: map[string]string{"actor": e.ActorID, "user": e.UserID, "role": e.RoleID, "permission": e.PermissionID, "revision": e.Version.Revision}}
	})
}
