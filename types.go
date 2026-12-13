// Package authorization provides explicit permissions and typed resource policies
// as an optional Hypercube plugin. Application code owns domain authorization rules.
package authorization

import (
	"context"
	"errors"
	"time"
)

var (
	// ErrUnauthenticated means no user identity was supplied.
	ErrUnauthenticated = errors.New("authorization: authentication required")
	// ErrForbidden means a permission or resource policy denied the operation.
	ErrForbidden = errors.New("authorization: operation not permitted")
	// ErrNotFound means a referenced user, role or permission does not exist.
	ErrNotFound = errors.New("authorization: record not found")
	// ErrConflict means another record already owns the requested name.
	ErrConflict = errors.New("authorization: name already exists")
	// ErrInvalidInput means configuration or operation inputs are invalid.
	ErrInvalidInput = errors.New("authorization: invalid input")
)

// Role groups a flat set of permissions. IDs remain stable when names change.
type Role struct {
	// ID is the immutable record identifier.
	ID string `json:"id"`
	// Name is unique and case-sensitive.
	Name string `json:"name"`
	// Description explains the role to administrators.
	Description string `json:"description"`
}

// Permission identifies an application capability or an explicit wildcard grant.
type Permission struct {
	// ID is the immutable record identifier.
	ID string `json:"id"`
	// Name is unique, case-sensitive, and dot-separated.
	Name string `json:"name"`
	// Description explains the capability to administrators.
	Description string `json:"description"`
}

// Version identifies a store installation and its committed authorization state.
type Version struct {
	// StoreID changes when a schema is freshly installed.
	StoreID string `json:"store_id"`
	// Revision changes atomically with effective mutations or explicit resets.
	Revision string `json:"revision"`
}

// Snapshot is a consistent, detached view of one user's grants and known names.
// Custom stores must return deterministically ordered, independent slices.
type Snapshot struct {
	// Version binds the entire snapshot to a committed store state.
	Version Version `json:"version"`
	// UserID identifies the account whose assignments were loaded.
	UserID string `json:"user_id"`
	// Roles contains literal role assignments, without synthetic admin roles.
	Roles []Role `json:"roles"`
	// DirectPermissions contains only permissions granted directly to the user.
	DirectPermissions []Permission `json:"direct_permissions"`
	// Permissions is the deduplicated union of direct and inherited permissions.
	Permissions []Permission `json:"permissions"`
	// KnownPermissions contains the current permission catalog, including patterns.
	KnownPermissions []string `json:"known_permissions"`
}

// Repository supplies operations within a single retryable transaction. Retaining
// it or performing delivery, logging, callbacks or external side effects is unsafe.
type Repository interface {
	// Role loads a role by immutable ID.
	Role(string) (Role, error)
	// Roles lists roles ordered by name.
	Roles() ([]Role, error)
	// PutRole inserts or updates a role while preserving unique names.
	PutRole(Role) error
	// DeleteRole deletes a role and its assignments; missing IDs are idempotent.
	DeleteRole(string) (bool, error)
	// Permission loads a permission by immutable ID.
	Permission(string) (Permission, error)
	// Permissions lists permissions ordered by name.
	Permissions() ([]Permission, error)
	// PutPermission inserts or updates a permission while preserving unique names.
	PutPermission(Permission) error
	// DeletePermission deletes a permission and all grants of it.
	DeletePermission(string) (bool, error)
	// UserRoles lists roles assigned to a user, ordered by name.
	UserRoles(string) ([]Role, error)
	// UserPermissions lists direct permissions assigned to a user.
	UserPermissions(string) ([]Permission, error)
	// RolePermissions lists permissions assigned to a role.
	RolePermissions(string) ([]Permission, error)
	// SetUserRoles replaces all role assignments and reports an effective change.
	SetUserRoles(string, []string) (bool, error)
	// SetUserPermissions replaces all direct grants and reports an effective change.
	SetUserPermissions(string, []string) (bool, error)
	// SetRolePermissions replaces a role's grants and reports an effective change.
	SetRolePermissions(string, []string) (bool, error)
	// ChangeVersion advances the revision within this transaction.
	ChangeVersion() (Version, error)
}

// Store owns authoritative records. All supported mutations must execute through
// Transact and update the version in that same transaction. Callbacks may retry.
type Store interface {
	// Version reads current committed state from the primary database, never cache.
	Version(context.Context) (Version, error)
	// Snapshot reads version, catalog and grants from one consistent transaction.
	Snapshot(context.Context, string) (Snapshot, error)
	// Transact executes a serializable callback, committing only a nil outcome.
	Transact(context.Context, func(Repository) error) error
}

// Event is immutable, credential-free metadata for a committed authorization change.
type Event struct {
	// Name identifies the mutation; ActorID is optional trusted actor metadata.
	Name, ActorID string
	// UserID identifies an affected user; empty for catalog and role mutations.
	UserID string
	// RoleID and PermissionID identify directly affected records when applicable.
	RoleID, PermissionID string
	// Version is the state committed by this mutation.
	Version Version
	// Time records notification creation using the configured clock.
	Time time.Time
}

// actorKey isolates trusted audit metadata from user-controlled request values.
type actorKey struct{}

// WithActor attaches audit metadata; it does not authenticate or authorize a caller.
func WithActor(ctx context.Context, userID string) context.Context {
	return context.WithValue(ctx, actorKey{}, userID)
}
