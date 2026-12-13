package authorization

import (
	"context"
	"database/sql"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-hypercube/go-hypercube/app"
	"github.com/go-hypercube/go-hypercube/config"
	"github.com/go-hypercube/go-hypercube/database"
	"github.com/go-hypercube/go-hypercube/event"
	"github.com/go-hypercube/go-hypercube/ratelimiter"
	auth "github.com/go-hypercube/hypercube-auth"
	memorycache "github.com/go-hypercube/hypercube-cache-memory"
	memoryqueue "github.com/go-hypercube/hypercube-queue-memory"
	memorylimit "github.com/go-hypercube/hypercube-ratelimiter-memory"
	"github.com/stretchr/testify/require"
)

// newPluginApplication supplies an unmigrated host and its authentication plugin.
func newPluginApplication(t *testing.T) (*app.App, *sql.DB, *auth.Plugin) {
	t.Helper()
	db, err := sql.Open("sqlite3", filepath.Join(t.TempDir(), "plugin.db")+"?_foreign_keys=on&_journal_mode=WAL&_busy_timeout=5000&_txlock=immediate")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	cfg, err := config.NewEnvConfigFromString("")
	require.NoError(t, err)
	a, err := app.New(&app.Options{Config: cfg, Database: db, DatabaseDialect: database.SQLite, Cache: memorycache.New(), Queue: memoryqueue.New(), Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	require.NoError(t, err)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		require.NoError(t, a.Shutdown(ctx))
	})
	ao := auth.DefaultOptions()
	ao.Email = false
	ao.Registration = false
	ao.Web = false
	ao.API = false
	ao.Hasher = testHasher{}
	ao.Keys = map[string][]byte{"one": []byte(strings.Repeat("k", 32))}
	ao.ActiveKey = "one"
	ao.NewRateLimiter = func(_ string, p ratelimiter.Policy) (ratelimiter.Limiter, error) { return memorylimit.New(p) }
	authentication, err := auth.New(ao)
	require.NoError(t, err)
	return a, db, authentication
}

// TestDefaultPluginLifecycleAndExplicitMigrations checks inherited dependencies
// and that the default store's registered migrations run only when requested.
func TestDefaultPluginLifecycleAndExplicitMigrations(t *testing.T) {
	a, db, authentication := newPluginApplication(t)
	z, err := New(DefaultOptions())
	require.NoError(t, err)
	require.NoError(t, a.UsePlugin(z, authentication))
	require.NoError(t, a.Setup(t.Context()))
	var tables int
	require.NoError(t, db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='authorization_roles'").Scan(&tables))
	require.Zero(t, tables, "registration must not migrate")
	s := app.Resolve[*Service](a)
	require.Same(t, app.Resolve[auth.UserDirectory](a), s.options.Users)
	require.Same(t, a.Cache(), s.options.Cache)
	require.NotNil(t, s.options.Logger)
	require.NotSame(t, slog.Default(), s.options.Logger, "plugins inherit a scoped application logger")
	require.Same(t, s.store, s.options.Store)
	require.NoError(t, a.MigrateAllUp(t.Context()))
	before, err := s.store.Version(t.Context())
	require.NoError(t, err)
	_, err = s.CreateRole(t.Context(), "accountant", "")
	require.NoError(t, err)
	require.NoError(t, a.Boot(t.Context()))
	roles, err := s.Roles(t.Context())
	require.NoError(t, err)
	require.Len(t, roles, 1)
	require.NoError(t, a.MigrateAllDown(t.Context()))
	require.NoError(t, a.MigrateAllUp(t.Context()))
	after, err := s.store.Version(t.Context())
	require.NoError(t, err)
	require.NotEqual(t, before.StoreID, after.StoreID)
	require.NotEqual(t, before.Revision, after.Revision)
	roles, err = s.Roles(t.Context())
	require.NoError(t, err)
	require.Empty(t, roles)
}

func TestRoleAnyAllAndSnapshotDetachment(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	r1, err := f.service.CreateRole(ctx, "writer", "")
	require.NoError(t, err)
	r2, err := f.service.CreateRole(ctx, "reviewer", "")
	require.NoError(t, err)
	require.NoError(t, f.service.SyncRoles(ctx, "alice", []string{r1.ID, r2.ID, r1.ID}))
	ok, err := f.service.HasAllRoles(ctx, "alice", "writer", "reviewer")
	require.NoError(t, err)
	require.True(t, ok)
	ok, err = f.service.HasAnyRole(ctx, "alice", "missing", "reviewer")
	require.NoError(t, err)
	require.True(t, ok)
	ok, err = f.service.HasAllRoles(ctx, "alice", "writer", "missing")
	require.NoError(t, err)
	require.False(t, ok)
	_, err = f.service.HasAllRoles(ctx, "alice")
	require.ErrorIs(t, err, ErrInvalidInput)
	p, err := f.service.CreatePermission(ctx, "posts.read", "")
	require.NoError(t, err)
	require.NoError(t, f.service.GrantRolePermission(ctx, r1.ID, p.ID))
	require.NoError(t, f.service.RequireAny(ctx, "alice", "missing", "posts.read"))
	ok, err = f.service.CanAll(ctx, "alice", "posts.read", "missing")
	require.NoError(t, err)
	require.False(t, ok)
	require.ErrorIs(t, f.service.RequireAll(ctx, "alice"), ErrInvalidInput)
	_, err = f.service.Can(ctx, "alice", "posts.*")
	require.ErrorIs(t, err, ErrInvalidInput)
	before, err := f.store.Version(ctx)
	require.NoError(t, err)
	require.NoError(t, f.service.AssignRole(ctx, "alice", r1.ID))
	after, err := f.store.Version(ctx)
	require.NoError(t, err)
	require.Equal(t, before, after, "idempotent changes should preserve cache revision")
	require.NoError(t, f.service.DeletePermission(ctx, p.ID))
	require.ErrorIs(t, f.service.Require(ctx, "alice", "posts.read"), ErrForbidden)
}

// TestNewServiceStandaloneDependencies checks that Options owns dependency
// selection and that cache, events and an explicit logger remain optional.
func TestNewServiceStandaloneDependencies(t *testing.T) {
	f := newFixture(t)
	o := DefaultOptions()
	o.Store = f.store
	o.Users = testUsers{}
	s, err := NewService(o)
	require.NoError(t, err)
	require.Same(t, slog.Default(), s.options.Logger)
	require.Nil(t, o.Logger, "construction must not modify caller options")
	p, err := s.CreatePermission(t.Context(), "standalone.read", "")
	require.NoError(t, err)
	require.NoError(t, s.GrantPermission(t.Context(), "alice", p.ID))
	require.NoError(t, s.Require(t.Context(), "alice", "standalone.read"))
	v, err := f.store.Snapshot(t.Context(), "alice")
	require.NoError(t, err)
	require.Equal(t, []Permission{p}, v.DirectPermissions)
}

// TestConstructorDependencyValidation distinguishes optional plugin dependencies
// from required standalone dependencies and rejects typed nils at both boundaries.
func TestConstructorDependencyValidation(t *testing.T) {
	f := newFixture(t)
	for _, test := range []struct {
		// name identifies the missing or unusable dependency.
		name string
		// configure removes or invalidates one dependency.
		configure func(*Options)
		// pluginValid allows only untyped nil dependencies to be inherited.
		pluginValid bool
	}{
		{"missing store", func(o *Options) { o.Store = nil }, true},
		{"missing users", func(o *Options) { o.Users = nil }, true},
		{"typed nil store", func(o *Options) { o.Store = (*SQLStore)(nil) }, false},
		{"typed nil users", func(o *Options) { o.Users = (*testUsers)(nil) }, false},
		{"typed nil cache", func(o *Options) { o.Cache = (*faultyCache)(nil) }, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			o := f.service.options
			o.Store = f.store
			test.configure(&o)
			s, err := NewService(o)
			require.ErrorIs(t, err, ErrInvalidInput)
			require.Nil(t, s)
			p, err := New(o)
			if test.pluginValid {
				require.NoError(t, err)
				require.NotNil(t, p)
			} else {
				require.ErrorIs(t, err, ErrInvalidInput)
				require.Nil(t, p)
			}
		})
	}
	_, err := NewSQLStore(nil, database.SQLite)
	require.ErrorIs(t, err, ErrInvalidInput)
}

// TestConstructorsRejectInvalidOptions ensures neither constructor silently
// replaces invalid settings with defaults, even when dependencies are supplied.
func TestConstructorsRejectInvalidOptions(t *testing.T) {
	f := newFixture(t)
	for _, test := range []struct {
		// name identifies the invalid configuration.
		name string
		// configure changes one validated setting.
		configure func(*Options)
	}{
		{"zero options", func(o *Options) { *o = Options{Store: f.store, Users: testUsers{}} }},
		{"empty prefix", func(o *Options) { o.CachePrefix = "" }},
		{"long prefix", func(o *Options) { o.CachePrefix = strings.Repeat("x", 129) }},
		{"zero TTL", func(o *Options) { o.CacheTTL = 0 }},
		{"negative TTL", func(o *Options) { o.CacheTTL = -time.Second }},
		{"nil clock", func(o *Options) { o.Clock = nil }},
		{"invalid admin role", func(o *Options) { o.SuperAdminRole = " bad" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			o := f.service.options
			o.Store = f.store
			test.configure(&o)
			s, err := NewService(o)
			require.ErrorIs(t, err, ErrInvalidInput)
			require.Nil(t, s)
			p, err := New(o)
			require.ErrorIs(t, err, ErrInvalidInput)
			require.Nil(t, p)
		})
	}
}

// TestPluginCustomDependenciesOwnMigrations checks that custom dependencies are
// respected and the host registers no authorization migrations for a custom store.
func TestPluginCustomDependenciesOwnMigrations(t *testing.T) {
	f := newFixture(t)
	a, db, authentication := newPluginApplication(t)
	bus, err := event.New(event.Options{})
	require.NoError(t, err)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		require.NoError(t, bus.Close(ctx))
	})
	o := f.service.options
	o.Store = f.store
	o.Users = &namedUsers{"external"}
	o.Events = bus.Client("custom")
	z, err := New(o)
	require.NoError(t, err)
	require.NoError(t, a.UsePlugin(z, authentication))
	require.NoError(t, a.Setup(t.Context()))
	s := app.Resolve[*Service](a)
	require.Same(t, o.Store, s.options.Store)
	require.Same(t, o.Users, s.options.Users)
	require.Same(t, o.Cache, s.options.Cache)
	require.Same(t, o.Logger, s.options.Logger)
	require.NotNil(t, s.options.Events)
	require.NotSame(t, o.Events, s.options.Events, "plugins always use the application's event client")
	require.NoError(t, a.MigrateAllUp(t.Context()))
	require.NoError(t, a.Boot(t.Context()))
	var tables int
	require.NoError(t, db.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name LIKE 'authorization_%'").Scan(&tables))
	require.Zero(t, tables, "custom stores own migrations")
	p, err := s.CreatePermission(t.Context(), "custom.read", "")
	require.NoError(t, err)
	require.NoError(t, s.GrantPermission(t.Context(), "external", p.ID))
	require.NoError(t, s.Require(t.Context(), "external", "custom.read"))
	require.NoError(t, a.MigrateAllDown(t.Context()))
	require.NoError(t, s.Require(t.Context(), "external", "custom.read"), "host rollback must not remove custom-store data")
}
