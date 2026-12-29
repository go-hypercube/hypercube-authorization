package authorization

import (
	"context"
	"database/sql"
	"flag"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-hypercube/go-hypercube/database"
	memorycache "github.com/go-hypercube/hypercube-cache-memory"
	_ "github.com/go-sql-driver/mysql"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"
)

var (
	// postgresDSN names a dedicated integration database; unset skips PostgreSQL.
	postgresDSN = flag.String("postgres-dsn", os.Getenv("POSTGRES_DSN"), "dedicated PostgreSQL integration database")
	// mysqlDSN names a dedicated integration database; unset skips MySQL.
	mysqlDSN = flag.String("mysql-dsn", os.Getenv("MYSQL_DSN"), "dedicated MySQL integration database")
)

func TestSQLIntegration(t *testing.T) {
	for _, test := range []struct {
		name, driver, dsn string
		dialect           database.Dialect
	}{
		{"postgres", "pgx", *postgresDSN, database.Postgres}, {"mysql", "mysql", *mysqlDSN, database.MySQL},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.dsn == "" {
				t.Skip("set dedicated database test DSN to run")
			}
			db, err := sql.Open(test.driver, test.dsn)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, db.Close()) })
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			require.NoError(t, db.PingContext(ctx))
			migrations, err := Migrations(test.dialect)
			require.NoError(t, err)
			owned := []string{}
			t.Cleanup(func() {
				cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				for i := len(owned) - 1; i >= 0; i-- {
					_, err := db.ExecContext(cleanup, "DROP TABLE "+owned[i])
					require.NoError(t, err)
				}
			})
			apply := func() {
				for _, m := range migrations {
					for _, statement := range m.Up {
						_, err := db.ExecContext(ctx, statement)
						require.NoError(t, err, "use a database without authorization tables; preexisting tables are never removed")
						if strings.HasPrefix(statement, "CREATE TABLE ") {
							owned = append(owned, strings.Fields(statement)[2])
						}
					}
				}
			}
			apply()
			assertNumericPrimaryKeys(t, db, test.dialect, "authorization_state", "authorization_roles", "authorization_permissions", "authorization_user_roles", "authorization_user_permissions", "authorization_role_permissions")
			store, err := NewSQLStore(db, test.dialect)
			require.NoError(t, err)
			o := DefaultOptions()
			o.Store = store
			o.Users = testUsers{}
			o.Cache = memorycache.New()
			o.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
			s, err := NewService(o)
			require.NoError(t, err)
			exercisePermissions(t, s)
			exerciseUnicodeUserIDs(t, s)
			r1, err := s.CreateRole(ctx, "Writer", "")
			require.NoError(t, err)
			r2, err := s.CreateRole(ctx, "writer", "")
			require.NoError(t, err)
			require.NotEqual(t, r1.ID, r2.ID)
			_, err = s.CreatePermission(ctx, "posts.Read", "")
			require.NoError(t, err)
			_, err = s.CreatePermission(ctx, "posts.read", "")
			require.NoError(t, err)
			_, err = s.CreateRole(ctx, "Writer", "")
			require.ErrorIs(t, err, ErrConflict)
			require.NoError(t, s.SyncRoles(ctx, "alice", []string{r1.ID}))
			require.ErrorIs(t, s.SyncRoles(ctx, "alice", []string{r2.ID, "missing"}), ErrNotFound)
			ok, err := s.HasRole(ctx, "alice", "Writer")
			require.NoError(t, err)
			require.True(t, ok)
			before, err := store.Version(ctx)
			require.NoError(t, err)
			for _, m := range migrations {
				for _, q := range m.Down {
					_, err = db.ExecContext(ctx, q)
					require.NoError(t, err)
				}
			}
			owned = nil
			migrations, err = Migrations(test.dialect)
			require.NoError(t, err)
			apply()
			after, err := store.Version(ctx)
			require.NoError(t, err)
			require.NotEqual(t, before.StoreID, after.StoreID)
		})
	}
}

func TestSQLiteMigrationRollbackAndFreshCacheIdentity(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	before, err := f.store.Version(ctx)
	require.NoError(t, err)
	migrations, err := Migrations(database.SQLite)
	require.NoError(t, err)
	for _, m := range migrations {
		for _, q := range m.Down {
			_, err = f.db.ExecContext(ctx, q)
			require.NoError(t, err)
		}
	}
	for _, m := range migrations {
		for _, q := range m.Up {
			_, err = f.db.ExecContext(ctx, q)
			require.NoError(t, err)
		}
	}
	after, err := f.store.Version(ctx)
	require.NoError(t, err)
	require.NotEqual(t, before.StoreID, after.StoreID)
	_, err = f.service.CreateRole(ctx, "fresh", "")
	require.NoError(t, err)
}
