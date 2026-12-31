package authorization

import (
	"context"
	"errors"
	"fmt"
	"slices"

	auth "github.com/go-hypercube/hypercube-auth"
	"github.com/google/uuid"
)

// CreateRole creates a uniquely named role with no grants.
func (s *Service) CreateRole(ctx context.Context, name, description string) (telemetryResult0 Role, telemetryResult1 error) {
	ctx,

		telemetryFinish := s.beginTelemetry(ctx, "CreateRole")
	defer telemetryFinish(&telemetryResult1, nil)

	v := Role{ID: uuid.NewString(), Name: name, Description: description}
	if err := validRoleName(name); err != nil {
		return Role{}, err
	}
	if len(description) > 4096 {
		return Role{}, fmt.Errorf("%w: description too long", ErrInvalidInput)
	}
	err := s.mutate(ctx, Event{Name: "role_created", RoleID: v.ID}, func(r Repository) (bool, error) { return true, r.PutRole(v) })
	return v, err
}

// UpdateRole changes a role's name and description while preserving its ID.
func (s *Service) UpdateRole(ctx context.Context, id, name, description string) (telemetryResult0 Role, telemetryResult1 error) {
	ctx,

		telemetryFinish := s.beginTelemetry(ctx, "UpdateRole")
	defer telemetryFinish(&telemetryResult1, nil)

	v := Role{ID: id, Name: name, Description: description}
	if err := validRoleName(name); err != nil {
		return Role{}, err
	}
	if len(description) > 4096 {
		return Role{}, fmt.Errorf("%w: description too long", ErrInvalidInput)
	}
	err := s.mutate(ctx, Event{Name: "role_updated", RoleID: id}, func(r Repository) (bool, error) {
		old, err := r.Role(id)
		if err != nil {
			return false, err
		}
		if old == v {
			return false, nil
		}
		return true, r.PutRole(v)
	})
	return v, err
}

// Role retrieves a role by immutable ID.
func (s *Service) Role(ctx context.Context, id string) (telemetryResult0 Role, telemetryResult1 error) {
	ctx,

		telemetryFinish := s.beginTelemetry(ctx, "Role")
	defer telemetryFinish(&telemetryResult1, nil)

	var out Role
	err := s.store.Transact(ctx, func(r Repository) error {
		var err error
		out, err = r.Role(id)
		return err
	})
	return out, err
}

// Roles lists all roles in case-sensitive name order.
func (s *Service) Roles(ctx context.Context) (telemetryResult0 []Role, telemetryResult1 error) {
	ctx,

		telemetryFinish := s.beginTelemetry(ctx, "Roles")
	defer telemetryFinish(&telemetryResult1, nil)

	var out []Role
	err := s.store.Transact(ctx, func(r Repository) error {
		var err error
		out, err = r.Roles()
		return err
	})
	return out, err
}

// DeleteRole removes a role and all references; deleting a missing role is harmless.
func (s *Service) DeleteRole(ctx context.Context, id string) (telemetryResult0 error) {
	ctx,

		telemetryFinish := s.beginTelemetry(ctx, "DeleteRole")
	defer telemetryFinish(&telemetryResult0, nil)

	return s.mutate(ctx, Event{Name: "role_deleted", RoleID: id}, func(r Repository) (bool, error) { return r.DeleteRole(id) })
}

// CreatePermission registers a concrete permission or explicit wildcard pattern.
func (s *Service) CreatePermission(ctx context.Context, name, description string) (telemetryResult0 Permission, telemetryResult1 error) {
	ctx,

		telemetryFinish := s.beginTelemetry(ctx, "CreatePermission")
	defer telemetryFinish(&telemetryResult1, nil)

	v := Permission{ID: uuid.NewString(), Name: name, Description: description}
	if err := validPermissionName(name); err != nil {
		return Permission{}, err
	}
	if len(description) > 4096 {
		return Permission{}, fmt.Errorf("%w: description too long", ErrInvalidInput)
	}
	err := s.mutate(ctx, Event{Name: "permission_created", PermissionID: v.ID}, func(r Repository) (bool, error) { return true, r.PutPermission(v) })
	return v, err
}

// UpdatePermission changes a permission's name and description while preserving ID.
func (s *Service) UpdatePermission(ctx context.Context, id, name, description string) (telemetryResult0 Permission, telemetryResult1 error) {
	ctx,

		telemetryFinish := s.beginTelemetry(ctx, "UpdatePermission")
	defer telemetryFinish(&telemetryResult1, nil)

	v := Permission{ID: id, Name: name, Description: description}
	if err := validPermissionName(name); err != nil {
		return Permission{}, err
	}
	if len(description) > 4096 {
		return Permission{}, fmt.Errorf("%w: description too long", ErrInvalidInput)
	}
	err := s.mutate(ctx, Event{Name: "permission_updated", PermissionID: id}, func(r Repository) (bool, error) {
		old, err := r.Permission(id)
		if err != nil {
			return false, err
		}
		if old == v {
			return false, nil
		}
		return true, r.PutPermission(v)
	})
	return v, err
}

// Permission retrieves a permission by immutable ID.
func (s *Service) Permission(ctx context.Context, id string) (telemetryResult0 Permission, telemetryResult1 error) {
	ctx,

		telemetryFinish := s.beginTelemetry(ctx, "Permission")
	defer telemetryFinish(&telemetryResult1, nil)

	var out Permission
	err := s.store.Transact(ctx, func(r Repository) error {
		var err error
		out, err = r.Permission(id)
		return err
	})
	return out, err
}

// Permissions lists the complete catalog in case-sensitive name order.
func (s *Service) Permissions(ctx context.Context) (telemetryResult0 []Permission, telemetryResult1 error) {
	ctx,

		telemetryFinish := s.beginTelemetry(ctx, "Permissions")
	defer telemetryFinish(&telemetryResult1, nil)

	var out []Permission
	err := s.store.Transact(ctx, func(r Repository) error {
		var err error
		out, err = r.Permissions()
		return err
	})
	return out, err
}

// DeletePermission removes a permission and all grants of it, idempotently.
func (s *Service) DeletePermission(ctx context.Context, id string) (telemetryResult0 error) {
	ctx,

		telemetryFinish := s.beginTelemetry(ctx, "DeletePermission")
	defer telemetryFinish(&telemetryResult0, nil)

	return s.mutate(ctx, Event{Name: "permission_deleted", PermissionID: id}, func(r Repository) (bool, error) { return r.DeletePermission(id) })
}

// RolePermissions lists a role's literal permission grants.
func (s *Service) RolePermissions(ctx context.Context, id string) (telemetryResult0 []Permission, telemetryResult1 error) {
	ctx,

		telemetryFinish := s.beginTelemetry(ctx, "RolePermissions")
	defer telemetryFinish(&telemetryResult1, nil)

	var out []Permission
	err := s.store.Transact(ctx, func(r Repository) error {
		if _, err := r.Role(id); err != nil {
			return err
		}
		var err error
		out, err = r.RolePermissions(id)
		return err
	})
	return out, err
}

// AssignRole adds a role without replacing existing roles.
func (s *Service) AssignRole(ctx context.Context, userID, roleID string) (telemetryResult0 error) {
	ctx,

		telemetryFinish := s.beginTelemetry(ctx, "AssignRole")
	defer telemetryFinish(&telemetryResult0, nil)

	return s.assign(ctx, userRoles, userID, []string{roleID}, addAssignment)
}

// RemoveRole removes one assignment without changing any other roles.
func (s *Service) RemoveRole(ctx context.Context, userID, roleID string) (telemetryResult0 error) {
	ctx,

		telemetryFinish := s.beginTelemetry(ctx, "RemoveRole")
	defer telemetryFinish(&telemetryResult0, nil)

	return s.assign(ctx, userRoles, userID, []string{roleID}, removeAssignment)
}

// SyncRoles atomically replaces all of a user's role assignments.
func (s *Service) SyncRoles(ctx context.Context, userID string, roleIDs []string) (telemetryResult0 error) {
	ctx,

		telemetryFinish := s.beginTelemetry(ctx, "SyncRoles")
	defer telemetryFinish(&telemetryResult0, nil)

	return s.assign(ctx, userRoles, userID, roleIDs, replaceAssignments)
}

// GrantPermission adds one direct user grant.
func (s *Service) GrantPermission(ctx context.Context, userID, permissionID string) (telemetryResult0 error) {
	ctx,

		telemetryFinish := s.beginTelemetry(ctx, "GrantPermission")
	defer telemetryFinish(&telemetryResult0, nil)

	return s.assign(ctx, userPermissions, userID, []string{permissionID}, addAssignment)
}

// RevokePermission removes one direct grant; inherited grants are unaffected.
func (s *Service) RevokePermission(ctx context.Context, userID, permissionID string) (telemetryResult0 error) {
	ctx,

		telemetryFinish := s.beginTelemetry(ctx, "RevokePermission")
	defer telemetryFinish(&telemetryResult0, nil)

	return s.assign(ctx, userPermissions, userID, []string{permissionID}, removeAssignment)
}

// SyncPermissions atomically replaces all of a user's direct permission grants.
// Permissions inherited from roles are unaffected.
func (s *Service) SyncPermissions(ctx context.Context, userID string, permissionIDs []string) (telemetryResult0 error) {
	ctx,

		telemetryFinish := s.beginTelemetry(ctx, "SyncPermissions")
	defer telemetryFinish(&telemetryResult0, nil)

	return s.assign(ctx, userPermissions, userID, permissionIDs, replaceAssignments)
}

// GrantRolePermission grants one permission to a role.
func (s *Service) GrantRolePermission(ctx context.Context, roleID, permissionID string) (telemetryResult0 error) {
	ctx,

		telemetryFinish := s.beginTelemetry(ctx, "GrantRolePermission")
	defer telemetryFinish(&telemetryResult0, nil)

	return s.assign(ctx, rolePermissions, roleID, []string{permissionID}, addAssignment)
}

// RevokeRolePermission removes one permission from a role.
func (s *Service) RevokeRolePermission(ctx context.Context, roleID, permissionID string) (telemetryResult0 error) {
	ctx,

		telemetryFinish := s.beginTelemetry(ctx, "RevokeRolePermission")
	defer telemetryFinish(&telemetryResult0, nil)

	return s.assign(ctx, rolePermissions, roleID, []string{permissionID}, removeAssignment)
}

// SyncRolePermissions atomically replaces all of a role's grants.
func (s *Service) SyncRolePermissions(ctx context.Context, roleID string, permissionIDs []string) (telemetryResult0 error) {
	ctx,

		telemetryFinish := s.beginTelemetry(ctx, "SyncRolePermissions")
	defer telemetryFinish(&telemetryResult0, nil)

	return s.assign(ctx, rolePermissions, roleID, permissionIDs, replaceAssignments)
}

// relation identifies the three supported assignment tables.
type relation uint8

const (
	// userRoles assigns roles to users.
	userRoles relation = iota
	// userPermissions assigns direct permissions to users.
	userPermissions
	// rolePermissions assigns permissions to roles.
	rolePermissions
)

// assignmentMode selects an incremental or complete assignment replacement.
type assignmentMode uint8

const (
	// addAssignment preserves existing assignments while adding the target.
	addAssignment assignmentMode = iota
	// removeAssignment removes only the supplied targets.
	removeAssignment
	// replaceAssignments sets the complete, possibly empty target collection.
	replaceAssignments
)

// assign validates every reference before replacing assignments inside one transaction.
func (s *Service) assign(ctx context.Context, kind relation, owner string, ids []string, mode assignmentMode) error {
	if kind != rolePermissions {
		if err := s.user(ctx, owner); err != nil {
			return err
		}
	}
	ids = slices.Clone(ids)
	for _, id := range ids {
		if id == "" {
			return fmt.Errorf("%w: empty assignment ID", ErrInvalidInput)
		}
	}
	e := Event{Name: []string{"user_roles_changed", "user_permissions_changed", "role_permissions_changed"}[kind]}
	if kind == rolePermissions {
		e.RoleID = owner
	} else {
		e.UserID = owner
	}
	if len(ids) == 1 {
		if kind == userRoles {
			e.RoleID = ids[0]
		} else {
			e.PermissionID = ids[0]
		}
	}
	return s.mutate(ctx, e, func(r Repository) (bool, error) {
		if kind == rolePermissions {
			if _, err := r.Role(owner); err != nil {
				return false, err
			}
		}
		if mode != removeAssignment {
			for _, id := range ids {
				if kind == userRoles {
					if _, err := r.Role(id); err != nil {
						return false, err
					}
				} else {
					if _, err := r.Permission(id); err != nil {
						return false, err
					}
				}
			}
		}
		current, err := assignmentIDs(r, kind, owner)
		if err != nil {
			return false, err
		}
		var next []string
		switch mode {
		case replaceAssignments:
			next = ids
		case addAssignment:
			next = append(current, ids...)
		case removeAssignment:
			next = slices.DeleteFunc(current, func(id string) bool { return slices.Contains(ids, id) })
		}
		switch kind {
		case userRoles:
			return r.SetUserRoles(owner, next)
		case userPermissions:
			return r.SetUserPermissions(owner, next)
		default:
			return r.SetRolePermissions(owner, next)
		}
	})
}

// assignmentIDs returns independent current IDs for incremental mutations.
func assignmentIDs(r Repository, kind relation, owner string) ([]string, error) {
	ids := []string{}
	if kind == userRoles {
		records, err := r.UserRoles(owner)
		if err != nil {
			return nil, err
		}
		for _, v := range records {
			ids = append(ids, v.ID)
		}
		return ids, nil
	}
	var records []Permission
	var err error
	if kind == userPermissions {
		records, err = r.UserPermissions(owner)
	} else {
		records, err = r.RolePermissions(owner)
	}
	if err != nil {
		return nil, err
	}
	for _, v := range records {
		ids = append(ids, v.ID)
	}
	return ids, nil
}

// user validates a target account outside retryable authorization transactions.
func (s *Service) user(ctx context.Context, id string) error {
	if err := validUserID(id); err != nil {
		return err
	}
	user, err := s.options.Users.User(ctx, id)
	if errors.Is(err, auth.ErrNotFound) {
		return fmt.Errorf("%w: user", ErrNotFound)
	}
	if err != nil {
		return fmt.Errorf("lookup authorization user: %w", err)
	}
	if user.ID != id {
		return fmt.Errorf("%w: use the exact account ID returned by the user directory", ErrInvalidInput)
	}
	return nil
}
