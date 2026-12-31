package authorization

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-hypercube/go-hypercube/cache"
)

// Service coordinates authoritative grant changes and revision-validated caching.
// It is safe for concurrent use. Its caller owns the store, cache and event bus.
type Service struct {
	// options is an immutable copy of construction-time configuration.
	options Options
	// store is the authoritative source of snapshots and revisions.
	store Store
}

// NewService requires a store and user directory in options. Start with
// DefaultOptions and supply Options.Store and Options.Users; cache and events
// are optional, and a nil logger uses slog.Default. Callers own all dependencies.
// Construction never migrates storage or starts background work.
func NewService(options Options) (*Service, error) {
	if err := options.validate(); err != nil {
		return nil, err
	}
	if options.Store == nil || options.Users == nil {
		return nil, fmt.Errorf("%w: store and user directory required", ErrInvalidInput)
	}
	if options.Logger == nil {
		options.Logger = slog.Default()
	}
	return &Service{options: options, store: options.Store}, nil
}

// Inspect returns literal roles, direct and effective grants and the catalog.
// It never synthesizes grants for super-admins. The result is caller-owned.
func (s *Service) Inspect(ctx context.Context, userID string) (telemetryResult0 Snapshot, telemetryResult1 error) {
	ctx,

		telemetryFinish := s.beginTelemetry(ctx, "Inspect")
	defer telemetryFinish(&telemetryResult1, nil)

	return s.snapshot(ctx, userID)
}

// snapshot validates the committed version before reusing any cached grant data.
func (s *Service) snapshot(ctx context.Context, userID string) (Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return Snapshot{}, err
	}
	if err := validUserID(userID); err != nil {
		return Snapshot{}, err
	}
	v, err := s.store.Version(ctx)
	if err != nil {
		return Snapshot{}, fmt.Errorf("read authorization revision: %w", err)
	}
	if !validVersion(v) {
		return Snapshot{}, fmt.Errorf("%w: invalid store revision", ErrInvalidInput)
	}
	if s.options.Cache != nil {
		encoded, cacheErr := s.options.Cache.Get(ctx, s.cacheKey(userID, v))
		if cacheErr == nil {
			var value Snapshot
			if json.Unmarshal([]byte(encoded), &value) == nil && value.UserID == userID && value.Version == v {
				return value, nil
			}
			s.options.Logger.WarnContext(ctx, "invalid authorization cache snapshot")
		} else if !errors.Is(cacheErr, cache.ErrNotFound) {
			s.options.Logger.WarnContext(ctx, "authorization cache read failed", "error", cacheErr)
		}
	}
	value, err := s.store.Snapshot(ctx, userID)
	if err != nil {
		return Snapshot{}, fmt.Errorf("load authorization grants: %w", err)
	}
	if value.UserID != userID || !validVersion(value.Version) {
		return Snapshot{}, fmt.Errorf("%w: invalid store snapshot", ErrInvalidInput)
	}
	if s.options.Cache != nil {
		encoded, encodeErr := json.Marshal(value)
		if encodeErr != nil {
			return Snapshot{}, encodeErr
		}
		if cacheErr := s.options.Cache.Set(ctx, s.cacheKey(userID, value.Version), string(encoded), s.options.CacheTTL); cacheErr != nil {
			s.options.Logger.WarnContext(ctx, "authorization cache write failed", "error", cacheErr)
		}
	}
	return value, nil
}

// cacheKey includes a hash of the complete user ID and application prefix.
func (s *Service) cacheKey(user string, v Version) string {
	hash := sha256.Sum256([]byte(s.options.CachePrefix + "\x00" + user))
	return "authorization:" + hex.EncodeToString(hash[:]) + ":" + v.StoreID + ":" + v.Revision
}

// validVersion rejects unusable custom-store identities instead of reusing cache keys.
func validVersion(v Version) bool { return v.StoreID != "" && v.Revision != "" }

// validUserID rejects anonymous and unsupported identifiers before storage access.
func validUserID(id string) error {
	if id == "" {
		return ErrUnauthenticated
	}
	if len(id) > 128 || !utf8.ValidString(id) || strings.TrimSpace(id) != id || strings.ContainsFunc(id, unicode.IsControl) {
		return fmt.Errorf("%w: user ID", ErrInvalidInput)
	}
	return nil
}

// Can reports whether a registered concrete permission is authorized.
func (s *Service) Can(ctx context.Context, userID, permission string) (telemetryResult0 bool, telemetryResult1 error) {
	ctx,

		telemetryFinish := s.beginTelemetry(ctx, "Can")
	defer telemetryFinish(&telemetryResult1, &telemetryResult0)

	return s.checkPermissions(ctx, userID, false, []string{permission})
}

// CanAny reports whether at least one registered concrete permission is authorized.
func (s *Service) CanAny(ctx context.Context, userID string, permissions ...string) (telemetryResult0 bool, telemetryResult1 error) {
	ctx,

		telemetryFinish := s.beginTelemetry(ctx, "CanAny")
	defer telemetryFinish(&telemetryResult1, &telemetryResult0)

	return s.checkPermissions(ctx, userID, false, permissions)
}

// CanAll reports whether every registered concrete permission is authorized.
func (s *Service) CanAll(ctx context.Context, userID string, permissions ...string) (telemetryResult0 bool, telemetryResult1 error) {
	ctx,

		telemetryFinish := s.beginTelemetry(ctx, "CanAll")
	defer telemetryFinish(&telemetryResult1, &telemetryResult0)

	return s.checkPermissions(ctx, userID, true, permissions)
}

// checkPermissions loads one fresh snapshot per operation, including any/all checks.
func (s *Service) checkPermissions(ctx context.Context, userID string, all bool, names []string) (allowed bool, err error) {
	started := time.Now()
	defer func() { s.observeDecision(ctx, "permission", userID, names, all, started, allowed, err) }()
	if len(names) == 0 {
		return false, fmt.Errorf("%w: permissions required", ErrInvalidInput)
	}
	for _, name := range names {
		if err := validPermissionName(name); err != nil {
			return false, err
		}
		if strings.Contains(name, "*") {
			return false, fmt.Errorf("%w: checks require concrete permission names", ErrInvalidInput)
		}
	}
	value, err := s.snapshot(ctx, userID)
	if err != nil {
		return false, err
	}
	admin := s.superAdmin(value)
	for _, name := range names {
		allowed := false
		if slices.Contains(value.KnownPermissions, name) {
			allowed = admin
			if !allowed {
				for _, p := range value.Permissions {
					if matchesPermission(p.Name, name, s.options.Wildcards) {
						allowed = true
						break
					}
				}
			}
		}
		if all && !allowed {
			return false, nil
		}
		if !all && allowed {
			return true, nil
		}
	}
	return all, nil
}

// Require denies an operation unless the concrete permission is authorized.
func (s *Service) Require(ctx context.Context, userID, permission string) (telemetryResult0 error) {
	ctx,

		telemetryFinish := s.beginTelemetry(ctx, "Require")
	defer telemetryFinish(&telemetryResult0, nil)

	ok, err := s.Can(ctx, userID, permission)
	return requireAllowed(ok, err)
}

// RequireAny denies an operation unless at least one permission is authorized.
func (s *Service) RequireAny(ctx context.Context, userID string, permissions ...string) (telemetryResult0 error) {
	ctx,

		telemetryFinish := s.beginTelemetry(ctx, "RequireAny")
	defer telemetryFinish(&telemetryResult0, nil)

	ok, err := s.CanAny(ctx, userID, permissions...)
	return requireAllowed(ok, err)
}

// RequireAll denies an operation unless every permission is authorized.
func (s *Service) RequireAll(ctx context.Context, userID string, permissions ...string) (telemetryResult0 error) {
	ctx,

		telemetryFinish := s.beginTelemetry(ctx, "RequireAll")
	defer telemetryFinish(&telemetryResult0, nil)

	ok, err := s.CanAll(ctx, userID, permissions...)
	return requireAllowed(ok, err)
}

// requireAllowed preserves operational failures and converts false to denial.
func requireAllowed(ok bool, err error) error {
	if err != nil {
		return err
	}
	if !ok {
		return ErrForbidden
	}
	return nil
}

// HasRole inspects a literal role assignment, without super-admin bypass.
func (s *Service) HasRole(ctx context.Context, userID, role string) (telemetryResult0 bool, telemetryResult1 error) {
	ctx,

		telemetryFinish := s.beginTelemetry(ctx, "HasRole")
	defer telemetryFinish(&telemetryResult1, &telemetryResult0)

	return s.checkRoles(ctx, userID, false, []string{role})
}

// HasAnyRole reports whether any literal role is assigned.
func (s *Service) HasAnyRole(ctx context.Context, userID string, roles ...string) (telemetryResult0 bool, telemetryResult1 error) {
	ctx,

		telemetryFinish := s.beginTelemetry(ctx, "HasAnyRole")
	defer telemetryFinish(&telemetryResult1, &telemetryResult0)

	return s.checkRoles(ctx, userID, false, roles)
}

// HasAllRoles reports whether all literal roles are assigned.
func (s *Service) HasAllRoles(ctx context.Context, userID string, roles ...string) (telemetryResult0 bool, telemetryResult1 error) {
	ctx,

		telemetryFinish := s.beginTelemetry(ctx, "HasAllRoles")
	defer telemetryFinish(&telemetryResult1, &telemetryResult0)

	return s.checkRoles(ctx, userID, true, roles)
}

// checkRoles evaluates an explicit any/all set against one fresh snapshot.
func (s *Service) checkRoles(ctx context.Context, userID string, all bool, names []string) (allowed bool, err error) {
	started := time.Now()
	defer func() { s.observeDecision(ctx, "role", userID, names, all, started, allowed, err) }()
	if len(names) == 0 {
		return false, fmt.Errorf("%w: roles required", ErrInvalidInput)
	}
	for _, name := range names {
		if err := validRoleName(name); err != nil {
			return false, err
		}
	}
	value, err := s.snapshot(ctx, userID)
	if err != nil {
		return false, err
	}
	for _, name := range names {
		found := slices.ContainsFunc(value.Roles, func(r Role) bool { return r.Name == name })
		if all && !found {
			return false, nil
		}
		if !all && found {
			return true, nil
		}
	}
	return all, nil
}

// IsSuperAdmin exposes the configured role test for explicit application policies.
func (s *Service) IsSuperAdmin(ctx context.Context, userID string) (allowed bool, err error) {
	ctx,

		telemetryFinish := s.beginTelemetry(ctx, "IsSuperAdmin")
	defer telemetryFinish(&err, &allowed)

	started := time.Now()
	defer func() { s.observeDecision(ctx, "super_admin", userID, nil, false, started, allowed, err) }()
	v, err := s.snapshot(ctx, userID)
	if err != nil {
		return false, err
	}
	return s.superAdmin(v), nil
}

// superAdmin tests actual role membership without recursive permission checks.
func (s *Service) superAdmin(v Snapshot) bool {
	return s.options.SuperAdminRole != "" && slices.ContainsFunc(v.Roles, func(r Role) bool { return r.Name == s.options.SuperAdminRole })
}

// mutate resets tentative state on retries and publishes only after confirmed commit.
func (s *Service) mutate(ctx context.Context, e Event, fn func(Repository) (bool, error)) error {
	changed := false
	err := s.store.Transact(ctx, func(r Repository) error {
		var err error
		changed, err = fn(r)
		if err != nil {
			return err
		}
		if changed {
			e.Version, err = r.ChangeVersion()
		}
		return err
	})
	if err != nil {
		return fmt.Errorf("%s: %w", e.Name, err)
	}
	if changed {
		e.ActorID, _ = ctx.Value(actorKey{}).(string)
		e.Time = s.options.Clock().UTC()
		s.options.Logger.InfoContext(ctx, "authorization changed", "event", e.Name, "actor_id", e.ActorID, "user_id", e.UserID, "role_id", e.RoleID, "permission_id", e.PermissionID, "revision", e.Version.Revision)
		if s.options.Events != nil {
			_ = s.options.Events.Publish(ctx, e)
		}
	}
	return nil
}

// ResetCache invalidates every grant snapshot, including caches on other instances.
// It is also required after unsupported direct SQL changes to grant records.
func (s *Service) ResetCache(ctx context.Context) (telemetryResult0 error) {
	ctx,

		telemetryFinish := s.beginTelemetry(ctx, "ResetCache")
	defer telemetryFinish(&telemetryResult0, nil)

	return s.mutate(ctx, Event{Name: "cache_reset"}, func(Repository) (bool, error) { return true, nil })
}
