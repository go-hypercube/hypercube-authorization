package authorization

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/go-hypercube/go-hypercube/i18n"
	"github.com/go-hypercube/go-hypercube/observe"
	"github.com/go-hypercube/go-hypercube/web"
	auth "github.com/go-hypercube/hypercube-auth"
)

// Policy is an application-owned, typed authorization rule. Returning nil allows
// the operation; ErrForbidden denies it; operational errors remain failures.
// Policies always execute, including for users with the configured admin role.
type Policy[T any] func(context.Context, string, T) error

// ResourceLoader loads one typed resource using the current request and its context.
type ResourceLoader[T any] func(*web.Context) (T, error)

// resourceKey is non-zero-sized so distinct handle pointers cannot compare equal.
type resourceKey struct{ _ byte }

// Resource is an immutable typed handle to a successfully authorized resource.
// Create one per loaded value using NewResource; reuse it between middleware and
// its handler. Distinct handles may safely carry the same Go type.
type Resource[T any] struct{ key *resourceKey }

// resourceValue boxes interface values so an authorized nil can be stored safely.
type resourceValue[T any] struct{ value T }

// NewResource creates an independent request-scoped resource handle.
func NewResource[T any]() *Resource[T] { return &Resource[T]{key: &resourceKey{}} }

// Get returns the resource authorized by this handle's middleware, if present.
func (r *Resource[T]) Get(c *web.Context) (T, bool) {
	var zero T
	if r == nil || r.key == nil {
		return zero, false
	}
	v, ok := c.Request.Context().Value(r.key).(resourceValue[T])
	return v.value, ok
}

// RequirePolicy loads and authorizes one resource, making it available only after
// the policy succeeds. Register auth.RequireAuth before this middleware.
func RequirePolicy[T any](resource *Resource[T], load ResourceLoader[T], policy Policy[T]) web.Middleware {
	return func(next web.Handler) web.Handler {
		return func(c *web.Context) error {
			user, err := requestUser(c)
			if err != nil {
				return authorizationHTTPError(err)
			}
			if resource == nil || resource.key == nil || load == nil || policy == nil {
				return fmt.Errorf("%w: resource, loader and policy required", ErrInvalidInput)
			}
			value, err := load(c)
			if err != nil {
				return authorizationHTTPError(err)
			}
			started := time.Now()
			policyCtx, scope := observe.Start(c.Request.Context(), observe.FromContext(c.Request.Context()), observe.Operation{Component: "authorization", Name: "policy", Kind: observe.KindInternal})
			err = func() (policyErr error) {
				defer func() {
					if value := recover(); value != nil {
						scope.End(observe.Result{Outcome: observe.OutcomeError, ErrorClass: "panic"})
						panic(value)
					}
					outcome := observe.OutcomeSuccess
					class := observe.Classify(policyErr)
					if policyErr != nil {
						outcome = observe.OutcomeError
						if telemetryErrorIs(policyErr, ErrForbidden) {
							outcome = "rejected"
							class = "rejected"
						}
					}
					scope.End(observe.Result{Outcome: outcome, ErrorClass: class})
				}()
				return policy(policyCtx, user, value)
			}()
			observePolicy(c, user, started, err)
			if err != nil {
				return authorizationHTTPError(err)
			}
			c.Request = c.Request.WithContext(context.WithValue(c.Request.Context(), resource.key, resourceValue[T]{value: value}))
			return next(c)
		}
	}
}

// RequirePermission enforces one concrete permission after authentication.
func RequirePermission(permission string) web.Middleware { return RequireAnyPermission(permission) }

// RequireAnyPermission enforces at least one concrete permission.
func RequireAnyPermission(permissions ...string) web.Middleware {
	names := slices.Clone(permissions)
	return requirement(func(ctx context.Context, s *Service, user string) error { return s.RequireAny(ctx, user, names...) })
}

// RequireAllPermissions enforces every concrete permission.
func RequireAllPermissions(permissions ...string) web.Middleware {
	names := slices.Clone(permissions)
	return requirement(func(ctx context.Context, s *Service, user string) error { return s.RequireAll(ctx, user, names...) })
}

// RequireRole enforces one literal role assignment, including for super-admins.
func RequireRole(role string) web.Middleware { return RequireAnyRole(role) }

// RequireAnyRole enforces at least one literal role assignment.
func RequireAnyRole(roles ...string) web.Middleware {
	names := slices.Clone(roles)
	return requirement(func(ctx context.Context, s *Service, user string) error {
		ok, err := s.HasAnyRole(ctx, user, names...)
		return requireAllowed(ok, err)
	})
}

// RequireAllRoles enforces every literal role assignment.
func RequireAllRoles(roles ...string) web.Middleware {
	names := slices.Clone(roles)
	return requirement(func(ctx context.Context, s *Service, user string) error {
		ok, err := s.HasAllRoles(ctx, user, names...)
		return requireAllowed(ok, err)
	})
}

// requirement resolves the configured service only after identifying the principal.
func requirement(check func(context.Context, *Service, string) error) web.Middleware {
	return func(next web.Handler) web.Handler {
		return func(c *web.Context) error {
			user, err := requestUser(c)
			if err != nil {
				return authorizationHTTPError(err)
			}
			if err = check(c.Request.Context(), web.Resolve[*Service](c), user); err != nil {
				return authorizationHTTPError(err)
			}
			return next(c)
		}
	}
}

// requestUser reads only the principal installed by the extracted auth module.
func requestUser(c *web.Context) (string, error) {
	p, ok := auth.Current(c.Request.Context())
	if !ok || p.UserID == "" {
		return "", ErrUnauthenticated
	}
	return p.UserID, nil
}

// authorizationHTTPError maps only expected denials; explicit loader HTTP errors
// and infrastructure errors keep their original meanings in the web renderer.
func authorizationHTTPError(err error) error {
	if errors.Is(err, ErrUnauthenticated) {
		return web.AbortLocalized(401, i18n.Message{ID: "authorization.authentication_required"})
	}
	if errors.Is(err, ErrForbidden) {
		return web.AbortLocalized(403, i18n.Message{ID: "authorization.forbidden"})
	}
	return err
}
