package authorization

import (
	"context"
	"database/sql"
	"io"
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/go-hypercube/go-hypercube/database"
	auth "github.com/go-hypercube/hypercube-auth"
	"github.com/stretchr/testify/require"
)

// defaultSQLiteService deliberately uses SQLite's default foreign_keys=OFF.
func defaultSQLiteService(t *testing.T) (*Service, *sql.DB) {
	t.Helper()
	db, err := sql.Open("sqlite3", filepath.Join(t.TempDir(), "default.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	migrations, err := Migrations(database.SQLite)
	require.NoError(t, err)
	for _, m := range migrations {
		for _, q := range m.Up {
			_, err = db.ExecContext(t.Context(), q)
			require.NoError(t, err)
		}
	}
	store, err := NewSQLStore(db, database.SQLite)
	require.NoError(t, err)
	o := DefaultOptions()
	o.Store = store
	o.Users = testUsers{}
	o.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	s, err := NewService(o)
	require.NoError(t, err)
	return s, db
}

func TestSQLiteDeletionWithoutForeignKeyEnforcement(t *testing.T) {
	s, db := defaultSQLiteService(t)
	ctx := t.Context()
	p, err := s.CreatePermission(ctx, "invoices.edit", "")
	require.NoError(t, err)
	r, err := s.CreateRole(ctx, "accountant", "")
	require.NoError(t, err)
	require.NoError(t, s.GrantRolePermission(ctx, r.ID, p.ID))
	require.NoError(t, s.AssignRole(ctx, "alice", r.ID))
	require.NoError(t, s.Require(ctx, "alice", "invoices.edit"))
	require.NoError(t, s.DeleteRole(ctx, r.ID))
	require.ErrorIs(t, s.Require(ctx, "alice", "invoices.edit"), ErrForbidden)
	var count int
	require.NoError(t, db.QueryRowContext(ctx, "SELECT COUNT(*) FROM authorization_user_roles").Scan(&count))
	require.Zero(t, count)
	require.NoError(t, db.QueryRowContext(ctx, "SELECT COUNT(*) FROM authorization_role_permissions").Scan(&count))
	require.Zero(t, count)
	require.NoError(t, s.GrantPermission(ctx, "alice", p.ID))
	require.NoError(t, s.DeletePermission(ctx, p.ID))
	require.NoError(t, db.QueryRowContext(ctx, "SELECT COUNT(*) FROM authorization_user_permissions").Scan(&count))
	require.Zero(t, count)
}

func TestOrphanedRoleRowsCannotGrantPermissions(t *testing.T) {
	s, db := defaultSQLiteService(t)
	ctx := t.Context()
	p, err := s.CreatePermission(ctx, "invoices.edit", "")
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, "INSERT INTO authorization_user_roles (user_id,role_id) VALUES ('alice','missing-role')")
	require.NoError(t, err)
	_, err = db.ExecContext(ctx, "INSERT INTO authorization_role_permissions (role_id,permission_id) VALUES ('missing-role',?)", p.ID)
	require.NoError(t, err)
	require.NoError(t, s.ResetCache(ctx))
	require.ErrorIs(t, s.Require(ctx, "alice", "invoices.edit"), ErrForbidden)
}

func TestInvalidUTF8CannotBecomeCachedAdminRole(t *testing.T) {
	f := newFixture(t, func(o *Options) { o.SuperAdminRole = "root\ufffd" })
	_, err := f.service.CreateRole(t.Context(), "root\xff", "")
	require.ErrorIs(t, err, ErrInvalidInput)
	r, err := f.service.CreateRole(t.Context(), "ordinary", "")
	require.NoError(t, err)
	_, err = f.service.UpdateRole(t.Context(), r.ID, "root\xff", "")
	require.ErrorIs(t, err, ErrInvalidInput)
	o := DefaultOptions()
	o.SuperAdminRole = "root\xff"
	_, err = New(o)
	require.ErrorIs(t, err, ErrInvalidInput)
	_, err = f.service.Can(t.Context(), "alice\xff", "invoices.edit")
	require.ErrorIs(t, err, ErrInvalidInput)
	_, err = f.service.CreatePermission(t.Context(), "invoices.edit", "")
	require.NoError(t, err)
	require.NoError(t, f.service.AssignRole(t.Context(), "alice", r.ID))
	for range 2 {
		ok, err := f.service.Can(t.Context(), "alice", "invoices.edit")
		require.NoError(t, err)
		require.False(t, ok, "cold and cached role checks must agree")
	}
}

func TestStandaloneDisabledAndBoundaryWildcards(t *testing.T) {
	f := newFixture(t, func(o *Options) { o.Wildcards = true })
	s, ctx := f.service, t.Context()
	ids := map[string]string{}
	for _, name := range []string{"*", "invoices.*", "invoices", "invoices.read", "invoices.read.extra", "posts.*.own", "posts.edit.own", "posts.edit.extra.own"} {
		p, err := s.CreatePermission(ctx, name, "")
		require.NoError(t, err)
		ids[name] = p.ID
	}
	require.NoError(t, s.GrantPermission(ctx, "alice", ids["invoices.*"]))
	require.NoError(t, s.GrantPermission(ctx, "alice", ids["posts.*.own"]))
	require.ErrorIs(t, s.Require(ctx, "alice", "invoices"), ErrForbidden, "trailing wildcard requires a nonempty suffix")
	require.NoError(t, s.Require(ctx, "alice", "invoices.read.extra"))
	require.NoError(t, s.Require(ctx, "alice", "posts.edit.own"))
	require.ErrorIs(t, s.Require(ctx, "alice", "posts.edit.extra.own"), ErrForbidden)
	require.NoError(t, s.GrantPermission(ctx, "bob", ids["*"]))
	require.NoError(t, s.RequireAll(ctx, "bob", "invoices", "posts.edit.extra.own"))
	require.ErrorIs(t, s.Require(ctx, "bob", "not.registered"), ErrForbidden)
	o := s.options
	o.Wildcards = false
	exact, err := NewService(o)
	require.NoError(t, err)
	require.ErrorIs(t, exact.Require(ctx, "bob", "invoices.read"), ErrForbidden)
	require.ErrorIs(t, exact.Require(ctx, "alice", "invoices.read"), ErrForbidden)
}

// aliasUsers models PostgreSQL UUID lookup normalizing an alternate input spelling.
type aliasUsers struct{ testUsers }

func (u aliasUsers) User(ctx context.Context, id string) (auth.User, error) {
	if id == "ALICE" {
		return auth.User{ID: "alice"}, nil
	}
	if id == "EMPTY" {
		return auth.User{}, nil
	}
	return u.testUsers.User(ctx, id)
}

func TestDirectoryIDMustMatchAssignmentTarget(t *testing.T) {
	f := newFixture(t, func(o *Options) { o.Users = aliasUsers{} })
	s, ctx := f.service, t.Context()
	r, err := s.CreateRole(ctx, "writer", "")
	require.NoError(t, err)
	p, err := s.CreatePermission(ctx, "posts.edit", "")
	require.NoError(t, err)
	require.NoError(t, s.AssignRole(ctx, "alice", r.ID))
	require.NoError(t, s.GrantPermission(ctx, "alice", p.ID))
	for _, id := range []string{"ALICE", "EMPTY"} {
		require.ErrorIs(t, s.AssignRole(ctx, id, r.ID), ErrInvalidInput)
		require.ErrorIs(t, s.RemoveRole(ctx, id, r.ID), ErrInvalidInput)
		require.ErrorIs(t, s.SyncRoles(ctx, id, nil), ErrInvalidInput)
		require.ErrorIs(t, s.RevokePermission(ctx, id, p.ID), ErrInvalidInput)
	}
	ok, err := s.HasRole(ctx, "alice", "writer")
	require.NoError(t, err)
	require.True(t, ok)
	require.NoError(t, s.Require(ctx, "alice", "posts.edit"))
}
