package authorization

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-hypercube/go-hypercube/database"
	"github.com/google/uuid"
)

// SQLStore persists grants in a caller-owned database. Construct it with NewSQLStore.
type SQLStore struct {
	// db is the primary connection pool; it must not route reads to stale replicas.
	db *sql.DB
	// dialect selects SQL syntax and transaction locking.
	dialect database.Dialect
}

// NewSQLStore validates dependencies without changing the schema or owning the pool.
func NewSQLStore(db *sql.DB, d database.Dialect) (*SQLStore, error) {
	if db == nil {
		return nil, fmt.Errorf("%w: database required", ErrInvalidInput)
	}
	if err := d.Validate(); err != nil {
		return nil, err
	}
	return &SQLStore{db: db, dialect: d}, nil
}

// Version reads authoritative state directly from the primary connection pool.
func (s *SQLStore) Version(ctx context.Context) (Version, error) {
	var v Version
	err := s.db.QueryRowContext(ctx, "SELECT store_id,revision FROM authorization_state WHERE singleton=1").Scan(&v.StoreID, &v.Revision)
	return v, sqlError(err)
}

// Transact serializes mutations on the state row before executing retryable work.
func (s *SQLStore) Transact(ctx context.Context, fn func(Repository) error) error {
	return s.transaction(ctx, false, func(r *sqlRepository) error {
		if s.dialect == database.SQLite {
			if _, err := r.exec("UPDATE authorization_state SET revision=revision WHERE singleton=1"); err != nil {
				return err
			}
		} else {
			var revision string
			if err := r.tx.QueryRowContext(ctx, "SELECT revision FROM authorization_state WHERE singleton=1 FOR UPDATE").Scan(&revision); err != nil {
				return err
			}
		}
		return fn(r)
	})
}

// transaction retries supported serialization/deadlock failures with bounded waits.
func (s *SQLStore) transaction(ctx context.Context, readOnly bool, fn func(*sqlRepository) error) error {
	for attempt := 0; ; attempt++ {
		err := s.attempt(ctx, readOnly, fn)
		if err == nil || attempt >= 7 || !retrySQL(err) {
			return sqlError(err)
		}
		timer := time.NewTimer(time.Duration(attempt+1) * 5 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// attempt owns one consistent read or serializable write transaction.
func (s *SQLStore) attempt(ctx context.Context, readOnly bool, fn func(*sqlRepository) error) error {
	isolation := sql.LevelSerializable
	if readOnly && s.dialect != database.SQLite {
		isolation = sql.LevelRepeatableRead
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: isolation, ReadOnly: readOnly})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err = fn(&sqlRepository{ctx: ctx, tx: tx, dialect: s.dialect}); err != nil {
		return err
	}
	return tx.Commit()
}

// Snapshot loads state, catalog and all effective grants from the same snapshot.
func (s *SQLStore) Snapshot(ctx context.Context, userID string) (Snapshot, error) {
	var out Snapshot
	err := s.transaction(ctx, true, func(r *sqlRepository) error {
		out = Snapshot{UserID: userID}
		if err := r.tx.QueryRowContext(ctx, "SELECT store_id,revision FROM authorization_state WHERE singleton=1").Scan(&out.Version.StoreID, &out.Version.Revision); err != nil {
			return err
		}
		var err error
		if out.Roles, err = r.UserRoles(userID); err != nil {
			return err
		}
		if out.DirectPermissions, err = r.UserPermissions(userID); err != nil {
			return err
		}
		q := "SELECT p.public_id,p.name,p.description FROM authorization_permissions p WHERE p.id IN (SELECT permission_id FROM authorization_user_permissions WHERE user_id=" + r.p(1) + " UNION SELECT rp.permission_id FROM authorization_role_permissions rp JOIN authorization_roles ar ON ar.id=rp.role_id JOIN authorization_user_roles ur ON ur.role_id=ar.id WHERE ur.user_id=" + r.p(2) + ")"
		if out.Permissions, err = r.permissions(q, userID, userID); err != nil {
			return err
		}
		all, err := r.Permissions()
		if err != nil {
			return err
		}
		out.KnownPermissions = make([]string, len(all))
		for i, p := range all {
			out.KnownPermissions[i] = p.Name
		}
		return nil
	})
	return out, err
}

// sqlRepository scopes SQL operations to the transaction and its context.
type sqlRepository struct {
	ctx     context.Context
	tx      *sql.Tx
	dialect database.Dialect
}

// p returns the dialect's numbered placeholder.
func (r *sqlRepository) p(n int) string { return r.dialect.Placeholder(n) }

// exec executes a statement inside the current transaction.
func (r *sqlRepository) exec(q string, args ...any) (sql.Result, error) {
	return r.tx.ExecContext(r.ctx, q, args...)
}

// Role retrieves a role by ID.
func (r *sqlRepository) Role(id string) (Role, error) {
	var v Role
	err := r.tx.QueryRowContext(r.ctx, "SELECT public_id,name,description FROM authorization_roles WHERE public_id="+r.p(1), id).Scan(&v.ID, &v.Name, &v.Description)
	return v, sqlError(err)
}

// Roles returns all roles in deterministic name order.
func (r *sqlRepository) Roles() ([]Role, error) {
	return r.roles("SELECT public_id,name,description FROM authorization_roles")
}

// roles scans and sorts role records without relying on database locale collation.
func (r *sqlRepository) roles(q string, args ...any) ([]Role, error) {
	rows, err := r.tx.QueryContext(r.ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Role{}
	for rows.Next() {
		var v Role
		if err = rows.Scan(&v.ID, &v.Name, &v.Description); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	slices.SortFunc(out, func(a, b Role) int { return strings.Compare(a.Name, b.Name) })
	return out, rows.Err()
}

// Permission retrieves a permission by ID.
func (r *sqlRepository) Permission(id string) (Permission, error) {
	var v Permission
	err := r.tx.QueryRowContext(r.ctx, "SELECT public_id,name,description FROM authorization_permissions WHERE public_id="+r.p(1), id).Scan(&v.ID, &v.Name, &v.Description)
	return v, sqlError(err)
}

// Permissions returns all permission records in deterministic name order.
func (r *sqlRepository) Permissions() ([]Permission, error) {
	return r.permissions("SELECT public_id,name,description FROM authorization_permissions")
}

// permissions scans and sorts permission records independently of SQL collation.
func (r *sqlRepository) permissions(q string, args ...any) ([]Permission, error) {
	rows, err := r.tx.QueryContext(r.ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Permission{}
	for rows.Next() {
		var v Permission
		if err = rows.Scan(&v.ID, &v.Name, &v.Description); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	slices.SortFunc(out, func(a, b Permission) int { return strings.Compare(a.Name, b.Name) })
	return out, rows.Err()
}

// PutRole persists a role, preserving ID and unique name constraints.
func (r *sqlRepository) PutRole(v Role) error { return r.put("roles", v.ID, v.Name, v.Description) }

// PutPermission persists a permission, preserving ID and unique name constraints.
func (r *sqlRepository) PutPermission(v Permission) error {
	return r.put("permissions", v.ID, v.Name, v.Description)
}

// put inserts or updates only a record with the same immutable ID.
func (r *sqlRepository) put(table, id, name, description string) error {
	var exists int
	err := r.tx.QueryRowContext(r.ctx, "SELECT 1 FROM authorization_"+table+" WHERE public_id="+r.p(1), id).Scan(&exists)
	if err == nil {
		_, err = r.exec("UPDATE authorization_"+table+" SET name="+r.p(1)+",description="+r.p(2)+" WHERE public_id="+r.p(3), name, description, id)
	} else if errors.Is(err, sql.ErrNoRows) {
		_, err = r.exec("INSERT INTO authorization_"+table+" (public_id,name,description) VALUES ("+r.p(1)+","+r.p(2)+","+r.p(3)+")", id, name, description)
	}
	return sqlError(err)
}

// DeleteRole explicitly removes assignments even when SQLite foreign keys are off.
func (r *sqlRepository) DeleteRole(id string) (bool, error) {
	changed := false
	for _, table := range []string{"user_roles", "role_permissions"} {
		deleted, err := r.deleteRows(table, "role_id", id)
		if err != nil {
			return false, err
		}
		changed = changed || deleted
	}
	deleted, err := r.deleteRows("roles", "public_id", id)
	return changed || deleted, err
}

// DeletePermission removes dependent grants independently of foreign-key settings.
func (r *sqlRepository) DeletePermission(id string) (bool, error) {
	changed := false
	for _, table := range []string{"user_permissions", "role_permissions"} {
		deleted, err := r.deleteRows(table, "permission_id", id)
		if err != nil {
			return false, err
		}
		changed = changed || deleted
	}
	deleted, err := r.deleteRows("permissions", "public_id", id)
	return changed || deleted, err
}

// deleteRows removes records using only fixed internal table/column identifiers.
func (r *sqlRepository) deleteRows(table, column, id string) (bool, error) {
	result, err := r.exec("DELETE FROM authorization_"+table+" WHERE "+column+"="+r.reference(column, r.p(1)), id)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	return n > 0, err
}

// UserRoles returns a user's assigned roles.
func (r *sqlRepository) UserRoles(user string) ([]Role, error) {
	return r.roles("SELECT r.public_id,r.name,r.description FROM authorization_roles r JOIN authorization_user_roles ur ON ur.role_id=r.id WHERE ur.user_id="+r.p(1), user)
}

// UserPermissions returns a user's direct grants.
func (r *sqlRepository) UserPermissions(user string) ([]Permission, error) {
	return r.permissions("SELECT p.public_id,p.name,p.description FROM authorization_permissions p JOIN authorization_user_permissions up ON up.permission_id=p.id WHERE up.user_id="+r.p(1), user)
}

// RolePermissions returns a role's grants.
func (r *sqlRepository) RolePermissions(role string) ([]Permission, error) {
	return r.permissions("SELECT p.public_id,p.name,p.description FROM authorization_permissions p JOIN authorization_role_permissions rp ON rp.permission_id=p.id WHERE rp.role_id=(SELECT id FROM authorization_roles WHERE public_id="+r.p(1)+")", role)
}

// SetUserRoles replaces a user's role assignments.
func (r *sqlRepository) SetUserRoles(user string, ids []string) (bool, error) {
	return r.set("user_roles", "user_id", "role_id", user, ids)
}

// SetUserPermissions replaces a user's direct grants.
func (r *sqlRepository) SetUserPermissions(user string, ids []string) (bool, error) {
	return r.set("user_permissions", "user_id", "permission_id", user, ids)
}

// SetRolePermissions replaces a role's grants.
func (r *sqlRepository) SetRolePermissions(role string, ids []string) (bool, error) {
	return r.set("role_permissions", "role_id", "permission_id", role, ids)
}

// set compares sorted IDs before replacing a relation; transaction locking keeps
// concurrent incremental operations from overwriting one another's changes.
func (r *sqlRepository) set(table, ownerColumn, targetColumn, owner string, ids []string) (bool, error) {
	rows, err := r.tx.QueryContext(r.ctx, "SELECT "+r.publicReference(table, targetColumn)+" FROM authorization_"+table+" WHERE "+ownerColumn+"="+r.reference(ownerColumn, r.p(1)), owner)
	if err != nil {
		return false, err
	}
	old := []string{}
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return false, err
		}
		old = append(old, id)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return false, err
	}
	want := slices.Clone(ids)
	slices.Sort(want)
	want = slices.Compact(want)
	slices.Sort(old)
	if slices.Equal(old, want) {
		return false, nil
	}
	if _, err = r.exec("DELETE FROM authorization_"+table+" WHERE "+ownerColumn+"="+r.reference(ownerColumn, r.p(1)), owner); err != nil {
		return false, err
	}
	for _, id := range want {
		if _, err = r.exec("INSERT INTO authorization_"+table+" ("+ownerColumn+","+targetColumn+") VALUES ("+r.reference(ownerColumn, r.p(1))+","+r.reference(targetColumn, r.p(2))+")", owner, id); err != nil {
			return false, err
		}
	}
	return true, nil
}

// ChangeVersion changes the state token in this transaction and returns its identity.
func (r *sqlRepository) ChangeVersion() (Version, error) {
	if _, err := r.exec("UPDATE authorization_state SET revision="+r.p(1)+" WHERE singleton=1", uuid.NewString()); err != nil {
		return Version{}, err
	}
	var v Version
	err := r.tx.QueryRowContext(r.ctx, "SELECT store_id,revision FROM authorization_state WHERE singleton=1").Scan(&v.StoreID, &v.Revision)
	return v, err
}

// retrySQL identifies supported transient transaction conflicts.
func retrySQL(err error) bool {
	var state interface{ SQLState() string }
	if errors.As(err, &state) {
		return state.SQLState() == "40001" || state.SQLState() == "40P01"
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "database is locked") || strings.Contains(message, "database table is locked") || strings.Contains(message, "error 1213") || strings.Contains(message, "error 1205")
}

// sqlError maps expected storage outcomes and preserves driver errors as causes.
func sqlError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	var state interface{ SQLState() string }
	if errors.As(err, &state) && state.SQLState() == "23505" {
		return fmt.Errorf("%w: %w", ErrConflict, err)
	}
	message := strings.ToLower(err.Error())
	if strings.Contains(message, "unique constraint failed") || strings.Contains(message, "error 1062") {
		return fmt.Errorf("%w: %w", ErrConflict, err)
	}
	return err
}

// reference translates a public role or permission identifier inside the transaction.
func (r *sqlRepository) reference(column, placeholder string) string {
	table := ""
	if column == "role_id" {
		table = "roles"
	}
	if column == "permission_id" {
		table = "permissions"
	}
	if table == "" {
		return placeholder
	}
	return "(SELECT id FROM authorization_" + table + " WHERE public_id=" + placeholder + ")"
}

// publicReference projects a relation's numeric reference as its public identifier.
func (r *sqlRepository) publicReference(relation, column string) string {
	table := "roles"
	if column == "permission_id" {
		table = "permissions"
	}
	return "(SELECT public_id FROM authorization_" + table + " WHERE id=authorization_" + relation + "." + column + ")"
}
