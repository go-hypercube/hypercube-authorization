package authorization

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/go-hypercube/go-hypercube/database"
	auth "github.com/go-hypercube/hypercube-auth"
	memorycache "github.com/go-hypercube/hypercube-cache-memory"
	_ "github.com/mattn/go-sqlite3"
	"github.com/stretchr/testify/require"
)

// testUsers supplies real account lookup semantics without authentication flows.
type testUsers struct{}

func (testUsers) User(_ context.Context, id string) (auth.User, error) {
	if id != "alice" && id != "bob" {
		return auth.User{}, auth.ErrNotFound
	}
	return auth.User{ID: id}, nil
}

// fixture owns a migrated SQL store and authorization service for each test.
type fixture struct {
	db      *sql.DB
	store   *SQLStore
	service *Service
}

func newFixture(t *testing.T, configure ...func(*Options)) *fixture {
	t.Helper()
	db, err := sql.Open("sqlite3", filepath.Join(t.TempDir(), "authorization.db")+"?_foreign_keys=on&_journal_mode=WAL&_busy_timeout=5000&_txlock=immediate")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	migrations, err := Migrations(database.SQLite)
	require.NoError(t, err)
	for _, m := range migrations {
		for _, statement := range m.Up {
			_, err = db.ExecContext(t.Context(), statement)
			require.NoError(t, err)
		}
	}
	assertNumericPrimaryKeys(t, db, database.SQLite, "authorization_state", "authorization_roles", "authorization_permissions", "authorization_user_roles", "authorization_user_permissions", "authorization_role_permissions")
	store, err := NewSQLStore(db, database.SQLite)
	require.NoError(t, err)
	options := DefaultOptions()
	options.Store = store
	options.Users = testUsers{}
	options.Cache = memorycache.New()
	options.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	for _, apply := range configure {
		apply(&options)
	}
	service, err := NewService(options)
	require.NoError(t, err)
	return &fixture{db, store, service}
}

func TestRoleAndDirectPermissions(t *testing.T) {
	f := newFixture(t)
	exercisePermissions(t, f.service)
}

// namedUsers limits account lookup to an explicit set of exact identifiers.
type namedUsers []string

// User returns an account only when its identifier matches a directory entry.
func (users namedUsers) User(_ context.Context, id string) (auth.User, error) {
	if !slices.Contains(users, id) {
		return auth.User{}, auth.ErrNotFound
	}
	return auth.User{ID: id}, nil
}

// TestUnicodeUserIDs checks Unicode assignments with the always-available SQLite store.
func TestUnicodeUserIDs(t *testing.T) {
	f := newFixture(t)
	exerciseUnicodeUserIDs(t, f.service)
}

// exerciseUnicodeUserIDs verifies Unicode storage, cached snapshots and exact
// account comparisons using the same service contract on every SQL dialect.
func exerciseUnicodeUserIDs(t *testing.T, service *Service) {
	t.Helper()
	ctx := t.Context()
	users := namedUsers{"مستخدم", "用户😀", "Jörg", "jörg", "é", "e\u0301", strings.Repeat("😀", 32)}
	options := service.options
	options.Users = users
	s, err := NewService(options)
	require.NoError(t, err)
	role, err := s.CreateRole(ctx, "unicode-members", "")
	require.NoError(t, err)
	inherited, err := s.CreatePermission(ctx, "unicode.inherited", "")
	require.NoError(t, err)
	direct, err := s.CreatePermission(ctx, "unicode.direct", "")
	require.NoError(t, err)
	require.NoError(t, s.GrantRolePermission(ctx, role.ID, inherited.ID))
	for _, id := range users {
		require.ErrorIs(t, s.RequireAny(ctx, id, inherited.Name, direct.Name), ErrForbidden, id)
		require.NoError(t, s.AssignRole(ctx, id, role.ID), id)
		require.NoError(t, s.GrantPermission(ctx, id, direct.ID), id)
		for range 2 {
			value, err := s.Inspect(ctx, id)
			require.NoError(t, err, id)
			require.Equal(t, id, value.UserID)
			require.Equal(t, []Role{role}, value.Roles)
			require.Equal(t, []Permission{direct}, value.DirectPermissions)
			require.NoError(t, s.RequireAll(ctx, id, inherited.Name, direct.Name), id)
		}
	}
	for i, id := range users {
		require.NoError(t, s.RemoveRole(ctx, id, role.ID), id)
		require.ErrorIs(t, s.Require(ctx, id, inherited.Name), ErrForbidden, id)
		require.NoError(t, s.Require(ctx, id, direct.Name), id)
		require.NoError(t, s.RevokePermission(ctx, id, direct.ID), id)
		require.ErrorIs(t, s.RequireAny(ctx, id, inherited.Name, direct.Name), ErrForbidden, id)
		if i+1 < len(users) {
			require.NoError(t, s.RequireAll(ctx, users[i+1], inherited.Name, direct.Name), users[i+1])
		}
	}
}

// exercisePermissions is the cross-dialect service contract.
func exercisePermissions(t *testing.T, s *Service) {
	t.Helper()
	ctx := t.Context()
	role, err := s.CreateRole(ctx, "accountant", "Billing staff")
	require.NoError(t, err)
	view, err := s.CreatePermission(ctx, "invoices.view", "Read invoices")
	require.NoError(t, err)
	edit, err := s.CreatePermission(ctx, "invoices.update", "Edit invoices")
	require.NoError(t, err)
	require.NoError(t, s.GrantRolePermission(ctx, role.ID, view.ID))
	require.NoError(t, s.AssignRole(ctx, "alice", role.ID))
	require.NoError(t, s.AssignRole(ctx, "alice", role.ID))
	require.NoError(t, s.GrantPermission(ctx, "alice", edit.ID))
	require.NoError(t, s.Require(ctx, "alice", "invoices.view"))
	require.NoError(t, s.RequireAll(ctx, "alice", "invoices.view", "invoices.update"))
	require.ErrorIs(t, s.Require(ctx, "bob", "invoices.view"), ErrForbidden)
	require.ErrorIs(t, s.Require(ctx, "alice", "invoices.unknown"), ErrForbidden)
	require.ErrorIs(t, s.Require(ctx, "", "invoices.view"), ErrUnauthenticated)
	require.ErrorIs(t, s.RequireAny(ctx, "alice"), ErrInvalidInput)
	require.NoError(t, s.RevokeRolePermission(ctx, role.ID, view.ID))
	require.ErrorIs(t, s.Require(ctx, "alice", "invoices.view"), ErrForbidden)
	require.NoError(t, s.GrantRolePermission(ctx, role.ID, edit.ID))
	require.NoError(t, s.RevokePermission(ctx, "alice", edit.ID))
	require.NoError(t, s.Require(ctx, "alice", "invoices.update"))
	require.NoError(t, s.RemoveRole(ctx, "alice", role.ID))
	require.NoError(t, s.RemoveRole(ctx, "alice", role.ID))
	require.ErrorIs(t, s.Require(ctx, "alice", "invoices.update"), ErrForbidden)
	_, err = s.CreateRole(ctx, "accountant", "")
	require.ErrorIs(t, err, ErrConflict)
	require.ErrorIs(t, s.AssignRole(ctx, "missing", role.ID), ErrNotFound)
	require.ErrorIs(t, s.AssignRole(ctx, "alice", "missing"), ErrNotFound)
	_, err = s.UpdateRole(ctx, role.ID, "Accountant", "renamed")
	require.NoError(t, err)
	roles, err := s.Roles(ctx)
	require.NoError(t, err)
	require.Len(t, roles, 1)
	require.Equal(t, "Accountant", roles[0].Name)
	_, err = s.UpdatePermission(ctx, view.ID, "invoices.read", "")
	require.NoError(t, err)
	_, err = s.Permission(ctx, view.ID)
	require.NoError(t, err)
	require.NoError(t, s.DeleteRole(ctx, role.ID))
	require.NoError(t, s.DeletePermission(ctx, view.ID))
	require.NoError(t, s.DeletePermission(ctx, view.ID))
}

// TestPermissionGrantsAreIdempotent ensures repeated direct and role grants
// neither duplicate assignments nor invalidate cached snapshots unnecessarily.
func TestPermissionGrantsAreIdempotent(t *testing.T) {
	f := newFixture(t)
	s, ctx := f.service, t.Context()
	r, err := s.CreateRole(ctx, "reader", "")
	require.NoError(t, err)
	p, err := s.CreatePermission(ctx, "posts.read", "")
	require.NoError(t, err)
	for _, grant := range []func() error{
		func() error { return s.GrantRolePermission(ctx, r.ID, p.ID) },
		func() error { return s.GrantPermission(ctx, "alice", p.ID) },
	} {
		require.NoError(t, grant())
		before, err := f.store.Version(ctx)
		require.NoError(t, err)
		require.NoError(t, grant())
		after, err := f.store.Version(ctx)
		require.NoError(t, err)
		require.Equal(t, before, after, "repeated grants must preserve the revision")
	}
	grants, err := s.RolePermissions(ctx, r.ID)
	require.NoError(t, err)
	require.Equal(t, []Permission{p}, grants)
	v, err := s.Inspect(ctx, "alice")
	require.NoError(t, err)
	require.Equal(t, []Permission{p}, v.DirectPermissions)
}

func TestSyncRollsBackInvalidReferences(t *testing.T) {
	f := newFixture(t)
	s, ctx := f.service, t.Context()
	r, err := s.CreateRole(ctx, "writer", "")
	require.NoError(t, err)
	p, err := s.CreatePermission(ctx, "posts.edit", "")
	require.NoError(t, err)
	require.NoError(t, s.SyncRoles(ctx, "alice", []string{r.ID}))
	require.ErrorIs(t, s.SyncRoles(ctx, "alice", []string{"missing"}), ErrNotFound)
	ok, err := s.HasRole(ctx, "alice", "writer")
	require.NoError(t, err)
	require.True(t, ok)
	require.NoError(t, s.SyncRolePermissions(ctx, r.ID, []string{p.ID}))
	require.ErrorIs(t, s.SyncRolePermissions(ctx, r.ID, []string{p.ID, "missing"}), ErrNotFound)
	require.NoError(t, s.Require(ctx, "alice", "posts.edit"))
	require.NoError(t, s.SyncPermissions(ctx, "alice", []string{p.ID}))
	require.ErrorIs(t, s.SyncPermissions(ctx, "alice", []string{"missing"}), ErrNotFound)
	require.NoError(t, s.SyncRoles(ctx, "alice", nil))
	require.NoError(t, s.Require(ctx, "alice", "posts.edit"))
	require.NoError(t, s.SyncPermissions(ctx, "alice", nil))
	require.ErrorIs(t, s.Require(ctx, "alice", "posts.edit"), ErrForbidden)
}

func TestWildcardAndSuperAdmin(t *testing.T) {
	f := newFixture(t, func(o *Options) {
		o.Wildcards = true
		o.SuperAdminRole = "root"
	})
	s, ctx := f.service, t.Context()
	for _, name := range []string{"invoices.*", "invoices.view", "invoices.update.own", "invoice.view", "Invoices.view", "posts.*.own", "posts.update.own", "posts.update.any", "*"} {
		_, err := s.CreatePermission(ctx, name, "")
		require.NoError(t, err)
	}
	permissions, err := s.Permissions(ctx)
	require.NoError(t, err)
	for _, p := range permissions {
		if p.Name == "invoices.*" || p.Name == "posts.*.own" {
			require.NoError(t, s.GrantPermission(ctx, "alice", p.ID))
		}
	}
	for name, want := range map[string]bool{"invoices.view": true, "invoices.update.own": true, "invoice.view": false, "Invoices.view": false, "invoices.unknown": false, "posts.update.own": true, "posts.update.any": false} {
		ok, err := s.Can(ctx, "alice", name)
		require.NoError(t, err)
		require.Equal(t, want, ok, name)
	}
	r, err := s.CreateRole(ctx, "root", "")
	require.NoError(t, err)
	require.NoError(t, s.AssignRole(ctx, "bob", r.ID))
	require.NoError(t, s.Require(ctx, "bob", "invoice.view"))
	ok, err := s.HasRole(ctx, "bob", "accountant")
	require.NoError(t, err)
	require.False(t, ok)
	require.ErrorIs(t, s.Require(ctx, "bob", "missing.permission"), ErrForbidden)
	require.NoError(t, s.DeleteRole(ctx, r.ID))
	require.ErrorIs(t, s.Require(ctx, "bob", "invoice.view"), ErrForbidden)
}

func TestNamesAndCancellation(t *testing.T) {
	f := newFixture(t)
	s, ctx := f.service, t.Context()
	for _, name := range []string{"", " bad", "bad ", "a..b", "a,b", "a*b", "a.**", "a.\nb"} {
		_, err := s.CreatePermission(ctx, name, "")
		require.ErrorIs(t, err, ErrInvalidInput, fmt.Sprintf("%q", name))
	}
	_, err := s.CreateRole(ctx, "Writer", "")
	require.NoError(t, err)
	_, err = s.CreateRole(ctx, "writer", "")
	require.NoError(t, err)
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	_, err = s.Can(canceled, "alice", "invoices.view")
	require.ErrorIs(t, err, context.Canceled)
}
