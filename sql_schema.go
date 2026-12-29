package authorization

import (
	"fmt"
	"strings"

	"github.com/go-hypercube/go-hypercube/database"
	"github.com/go-hypercube/go-hypercube/migration"
)

// Migrations returns explicit dialect-specific installation and rollback SQL.
// Each fresh installation receives a new cache identity, preventing reuse of
// snapshots retained from an earlier installation or a different database.
func Migrations(d database.Dialect) ([]*migration.Migration, error) {
	if err := d.Validate(); err != nil {
		return nil, err
	}
	id, name, user := "VARCHAR(36)", "VARCHAR(191)", "VARCHAR(128)"
	if d == database.MySQL {
		id += " CHARACTER SET ascii COLLATE ascii_bin"
		name += " CHARACTER SET utf8mb4 COLLATE utf8mb4_bin"
		user += " CHARACTER SET utf8mb4 COLLATE utf8mb4_bin"
	}
	// Generate tokens at execution, since registered SQL can be rolled back and
	// reapplied without constructing another plugin or migration instance.
	token := "lower(hex(randomblob(16)))"
	switch d {
	case database.Postgres:
		token = "gen_random_uuid()::text"
	case database.MySQL:
		token = "UUID()"
	}
	up := []string{
		fmt.Sprintf("CREATE TABLE authorization_state (id %s, singleton INTEGER NOT NULL UNIQUE CHECK (singleton=1), store_id %s NOT NULL, revision %s NOT NULL)", generatedPrimaryKey(d), id, id),
		fmt.Sprintf("INSERT INTO authorization_state (singleton,store_id,revision) VALUES (1,%s,%s)", token, token),
		fmt.Sprintf("CREATE TABLE authorization_roles (id %s, public_id %s NOT NULL UNIQUE, name %s NOT NULL UNIQUE, description TEXT NOT NULL)", generatedPrimaryKey(d), id, name),
		fmt.Sprintf("CREATE TABLE authorization_permissions (id %s, public_id %s NOT NULL UNIQUE, name %s NOT NULL UNIQUE, description TEXT NOT NULL)", generatedPrimaryKey(d), id, name),
		fmt.Sprintf("CREATE TABLE authorization_user_roles (id %s, user_id %s NOT NULL, role_id BIGINT NOT NULL, UNIQUE (user_id,role_id), FOREIGN KEY (role_id) REFERENCES authorization_roles(id) ON DELETE CASCADE)", generatedPrimaryKey(d), user),
		"CREATE INDEX authorization_user_roles_role_idx ON authorization_user_roles (role_id)",
		fmt.Sprintf("CREATE TABLE authorization_user_permissions (id %s, user_id %s NOT NULL, permission_id BIGINT NOT NULL, UNIQUE (user_id,permission_id), FOREIGN KEY (permission_id) REFERENCES authorization_permissions(id) ON DELETE CASCADE)", generatedPrimaryKey(d), user),
		"CREATE INDEX authorization_user_permissions_permission_idx ON authorization_user_permissions (permission_id)",
		fmt.Sprintf("CREATE TABLE authorization_role_permissions (id %s, role_id BIGINT NOT NULL, permission_id BIGINT NOT NULL, UNIQUE (role_id,permission_id), FOREIGN KEY (role_id) REFERENCES authorization_roles(id) ON DELETE CASCADE, FOREIGN KEY (permission_id) REFERENCES authorization_permissions(id) ON DELETE CASCADE)", generatedPrimaryKey(d)),
		"CREATE INDEX authorization_role_permissions_permission_idx ON authorization_role_permissions (permission_id)",
	}
	if d == database.MySQL {
		for i, q := range up {
			if strings.HasPrefix(q, "CREATE TABLE ") {
				up[i] += " ENGINE=InnoDB DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin"
			}
		}
	}
	down := []string{"DROP TABLE authorization_role_permissions", "DROP TABLE authorization_user_permissions", "DROP TABLE authorization_user_roles", "DROP TABLE authorization_permissions", "DROP TABLE authorization_roles", "DROP TABLE authorization_state"}
	return []*migration.Migration{{MigrationName: "001_authorization", Up: up, Down: down}}, nil
}
