package authorization

import (
	"fmt"
	"log/slog"
	"reflect"
	"time"

	"github.com/go-hypercube/go-hypercube/observe"

	"github.com/go-hypercube/go-hypercube/cache"
	"github.com/go-hypercube/go-hypercube/event"
	auth "github.com/go-hypercube/hypercube-auth"
)

// Options configures plugin and standalone services. Start with DefaultOptions.
type Options struct {
	// Instrumentation receives value-only operation telemetry; nil disables standalone observation.
	Instrumentation observe.Instrumentation
	// Store is required for standalone services. Plugins create a SQL store when
	// omitted; custom-store owners supply migrations and manage the store lifecycle.
	Store Store
	// Users validates assignment targets and is required for standalone services.
	// Plugins resolve the application's auth.UserDirectory when omitted.
	Users auth.UserDirectory
	// Cache accelerates snapshots; plugins inherit the application's when omitted.
	Cache cache.Cache
	// CachePrefix isolates applications using a shared cache backend.
	CachePrefix string
	// CacheTTL bounds retention only; revisions enforce freshness independently.
	CacheTTL time.Duration
	// Wildcards enables explicit dot-separated wildcard grants.
	Wildcards bool
	// SuperAdminRole names a role bypassing permission checks, never resource policies.
	SuperAdminRole string
	// Events publishes committed mutations. Plugins always use the application
	// client, replacing any configured value; standalone services may omit it.
	Events *event.Client
	// Logger records cache failures and committed changes. Plugins inherit the
	// application's scoped logger when omitted; standalone services use slog.Default.
	Logger *slog.Logger
	// Clock supplies audit event timestamps; it does not control authorization expiry.
	Clock func() time.Time
}

// DefaultOptions returns exact permissions, no privileged role and bounded caching.
func DefaultOptions() Options {
	return Options{CachePrefix: "authorization", CacheTTL: 5 * time.Minute, Clock: time.Now}
}

// validate checks shared configuration before any storage is acquired.
func (o Options) validate() error {
	if o.CachePrefix == "" || len(o.CachePrefix) > 128 || o.CacheTTL <= 0 || o.Clock == nil {
		return fmt.Errorf("%w: cache prefix, positive TTL and clock required", ErrInvalidInput)
	}
	for _, v := range []any{o.Store, o.Users, o.Cache} {
		if v != nil && nilValue(v) {
			return fmt.Errorf("%w: typed nil dependency", ErrInvalidInput)
		}
	}
	if o.SuperAdminRole != "" {
		return validRoleName(o.SuperAdminRole)
	}
	return nil
}

// nilValue recognizes typed nil interfaces at construction boundaries.
func nilValue(v any) bool {
	if v == nil {
		return true
	}
	r := reflect.ValueOf(v)
	switch r.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Slice, reflect.Func, reflect.Interface, reflect.Chan:
		return r.IsNil()
	}
	return false
}
