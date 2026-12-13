package authorization

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/go-hypercube/go-hypercube/cmd"
)

// manageCommand exposes trusted administration through framework command arguments.
type manageCommand struct{ service *Service }

// Name returns the command's name inside the authorization namespace.
func (c *manageCommand) Name() string { return "manage" }

// commandFlags names valid flags and required inputs for one explicit operation.
type commandFlags struct{ allowed, required []string }

// managementOperations keeps flag acceptance narrow to prevent ignored arguments.
var managementOperations = map[string]commandFlags{
	"role/create":           {[]string{"name", "description"}, []string{"name"}},
	"role/list":             {},
	"role/get":              {[]string{"id"}, []string{"id"}},
	"role/update":           {[]string{"id", "name", "description"}, []string{"id", "name"}},
	"role/delete":           {[]string{"id"}, []string{"id"}},
	"role/permissions":      {[]string{"id"}, []string{"id"}},
	"role/grant":            {[]string{"id", "permission"}, []string{"id", "permission"}},
	"role/revoke":           {[]string{"id", "permission"}, []string{"id", "permission"}},
	"role/sync-permissions": {[]string{"id", "permissions"}, []string{"id", "permissions"}},
	"permission/create":     {[]string{"name", "description"}, []string{"name"}},
	"permission/list":       {},
	"permission/get":        {[]string{"id"}, []string{"id"}},
	"permission/update":     {[]string{"id", "name", "description"}, []string{"id", "name"}},
	"permission/delete":     {[]string{"id"}, []string{"id"}},
	"user/assign-role":      {[]string{"user", "role"}, []string{"user", "role"}},
	"user/remove-role":      {[]string{"user", "role"}, []string{"user", "role"}},
	"user/sync-roles":       {[]string{"user", "roles"}, []string{"user", "roles"}},
	"user/grant":            {[]string{"user", "permission"}, []string{"user", "permission"}},
	"user/revoke":           {[]string{"user", "permission"}, []string{"user", "permission"}},
	"user/sync-permissions": {[]string{"user", "permissions"}, []string{"user", "permissions"}},
	"user/inspect":          {[]string{"user"}, []string{"user"}},
}

// Run parses one management operation without global arguments or process exits.
// Sync operations require an explicitly supplied list flag; an empty list clears it.
func (c *manageCommand) Run(ctx context.Context, a *cmd.App) (any, error) {
	args := a.Args()
	if len(args) < 2 {
		return nil, fmt.Errorf("%w: expected role|permission|user followed by an operation", ErrInvalidInput)
	}
	operation := args[0] + "/" + args[1]
	spec, ok := managementOperations[operation]
	if !ok {
		return nil, fmt.Errorf("%w: unknown operation %q", ErrInvalidInput, operation)
	}
	flags := flag.NewFlagSet("authorization/manage "+operation, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	values := map[string]*string{}
	for _, name := range spec.allowed {
		values[name] = flags.String(name, "", "operation value")
	}
	actor := flags.String("actor", "", "trusted audit actor ID")
	if err := flags.Parse(args[2:]); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidInput, err)
	}
	if flags.NArg() != 0 {
		return nil, fmt.Errorf("%w: unexpected positional arguments", ErrInvalidInput)
	}
	seen := map[string]bool{}
	flags.Visit(func(f *flag.Flag) { seen[f.Name] = true })
	for _, name := range spec.required {
		if !seen[name] || (*values[name] == "" && name != "roles" && name != "permissions") {
			return nil, fmt.Errorf("%w: --%s is required", ErrInvalidInput, name)
		}
	}
	get := func(name string) string {
		if value := values[name]; value != nil {
			return *value
		}
		return ""
	}
	if *actor != "" {
		ctx = WithActor(ctx, *actor)
	}
	return c.execute(ctx, operation, get)
}

// execute dispatches parsed inputs to the same transactional public service API.
func (c *manageCommand) execute(ctx context.Context, operation string, get func(string) string) (any, error) {
	s := c.service
	switch operation {
	case "role/create":
		return s.CreateRole(ctx, get("name"), get("description"))
	case "role/list":
		return s.Roles(ctx)
	case "role/get":
		return s.Role(ctx, get("id"))
	case "role/update":
		return s.UpdateRole(ctx, get("id"), get("name"), get("description"))
	case "role/delete":
		return nil, s.DeleteRole(ctx, get("id"))
	case "role/permissions":
		return s.RolePermissions(ctx, get("id"))
	case "role/grant":
		return nil, s.GrantRolePermission(ctx, get("id"), get("permission"))
	case "role/revoke":
		return nil, s.RevokeRolePermission(ctx, get("id"), get("permission"))
	case "role/sync-permissions":
		ids, err := commandIDs(get("permissions"))
		if err != nil {
			return nil, err
		}
		return nil, s.SyncRolePermissions(ctx, get("id"), ids)
	case "permission/create":
		return s.CreatePermission(ctx, get("name"), get("description"))
	case "permission/list":
		return s.Permissions(ctx)
	case "permission/get":
		return s.Permission(ctx, get("id"))
	case "permission/update":
		return s.UpdatePermission(ctx, get("id"), get("name"), get("description"))
	case "permission/delete":
		return nil, s.DeletePermission(ctx, get("id"))
	case "user/assign-role":
		return nil, s.AssignRole(ctx, get("user"), get("role"))
	case "user/remove-role":
		return nil, s.RemoveRole(ctx, get("user"), get("role"))
	case "user/sync-roles":
		ids, err := commandIDs(get("roles"))
		if err != nil {
			return nil, err
		}
		return nil, s.SyncRoles(ctx, get("user"), ids)
	case "user/grant":
		return nil, s.GrantPermission(ctx, get("user"), get("permission"))
	case "user/revoke":
		return nil, s.RevokePermission(ctx, get("user"), get("permission"))
	case "user/sync-permissions":
		ids, err := commandIDs(get("permissions"))
		if err != nil {
			return nil, err
		}
		return nil, s.SyncPermissions(ctx, get("user"), ids)
	case "user/inspect":
		return s.Inspect(ctx, get("user"))
	default:
		return nil, fmt.Errorf("%w: unsupported operation", ErrInvalidInput)
	}
}

// commandIDs parses explicit comma-separated record IDs, allowing a cleared list.
func commandIDs(value string) ([]string, error) {
	if value == "" {
		return nil, nil
	}
	ids := strings.Split(value, ",")
	for _, id := range ids {
		if id == "" || strings.TrimSpace(id) != id {
			return nil, fmt.Errorf("%w: invalid ID list", ErrInvalidInput)
		}
	}
	return ids, nil
}

// resetCommand invalidates versioned snapshots without scanning cache keys.
type resetCommand struct{ service *Service }

// Name returns the command's name within the authorization namespace.
func (c *resetCommand) Name() string { return "cache-reset" }

// Run advances the authoritative revision; arguments are rejected explicitly.
func (c *resetCommand) Run(ctx context.Context, a *cmd.App) (any, error) {
	if len(a.Args()) != 0 {
		return nil, fmt.Errorf("%w: cache-reset takes no arguments", ErrInvalidInput)
	}
	return nil, c.service.ResetCache(ctx)
}
