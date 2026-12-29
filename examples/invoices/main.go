// Command invoices demonstrates auth, authorization, typed invoice policies and
// the same management commands available to any Hypercube host application.
package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/go-hypercube/go-hypercube/app"
	"github.com/go-hypercube/go-hypercube/config"
	"github.com/go-hypercube/go-hypercube/database"
	"github.com/go-hypercube/go-hypercube/migration"
	"github.com/go-hypercube/go-hypercube/ratelimiter"
	"github.com/go-hypercube/go-hypercube/web"
	auth "github.com/go-hypercube/hypercube-auth"
	authorization "github.com/go-hypercube/hypercube-authorization"
	memorycache "github.com/go-hypercube/hypercube-cache-memory"
	sqlqueue "github.com/go-hypercube/hypercube-queue-sql"
	memorylimit "github.com/go-hypercube/hypercube-ratelimiter-memory"
	"github.com/google/uuid"
	_ "github.com/mattn/go-sqlite3"
)

// invoice belongs to this example's domain, not to either security plugin.
type invoice struct {
	// ID identifies the invoice; OwnerID is assigned from the authenticated principal.
	ID, OwnerID string
	// Status restricts editing; Notes is the editable sample content.
	Status, Notes string
}

// invoicePolicy combines ordinary application rules with permission checks.
type invoicePolicy struct{ access *authorization.Service }

// View permits any-invoice access or own-invoice access with matching ownership.
func (p invoicePolicy) View(ctx context.Context, user string, v invoice) error {
	ok, err := p.access.Can(ctx, user, "invoices.view.any")
	if err != nil {
		return err
	}
	if ok {
		return nil
	}
	if v.OwnerID != user {
		return authorization.ErrForbidden
	}
	return p.access.Require(ctx, user, "invoices.view.own")
}

// Update always checks invoice state, including for configured super-admins.
func (p invoicePolicy) Update(ctx context.Context, user string, v invoice) error {
	if v.Status != "draft" {
		return authorization.ErrForbidden
	}
	ok, err := p.access.Can(ctx, user, "invoices.update.any")
	if err != nil {
		return err
	}
	if ok {
		return nil
	}
	if v.OwnerID != user {
		return authorization.ErrForbidden
	}
	return p.access.Require(ctx, user, "invoices.update.own")
}

// main reports errors and chooses the process exit code at the executable boundary.
func main() {
	if err := run(); err != nil {
		slog.Error("invoice example failed", "error", err)
		os.Exit(1)
	}
}

// run owns connections, lifecycle, optional migrations/management and the HTTP server.
func run() (runErr error) {
	env := flag.String("env", ".env", "dotenv file; empty uses environment only")
	path := flag.String("db", "invoices-example.db", "SQLite database path")
	migrate := flag.Bool("migrate", false, "apply all registered migrations and exit")
	seed := flag.Bool("seed-permissions", false, "explicitly register the example's permissions and exit")
	address := flag.String("address", "127.0.0.1:8080", "HTTP listen address")
	flag.Parse()
	cfg, err := config.NewEnvConfig(*env)
	if err != nil {
		return err
	}
	authOptions, err := authOptions(cfg)
	if err != nil {
		return err
	}
	authOptions.UI = true
	authOptions.LoginRedirect = "/auth/account"
	// This single-process example shares one limiter per auth rule. Production
	// deployments can supply the existing SQL, Redis or Valkey rate-limit driver.
	authOptions.NewRateLimiter = func(_ string, p ratelimiter.Policy) (ratelimiter.Limiter, error) { return memorylimit.New(p) }
	authentication, err := auth.New(authOptions)
	if err != nil {
		return err
	}
	o := authorization.DefaultOptions()
	permissions, err := authorization.New(o)
	if err != nil {
		return err
	}
	db, err := sql.Open("sqlite3", *path+"?_foreign_keys=on&_journal_mode=WAL&_busy_timeout=5000&_txlock=immediate")
	if err != nil {
		return err
	}
	releaseResources := true
	defer func() {
		if releaseResources && !errors.Is(runErr, web.ErrHandlersRunning) {
			runErr = errors.Join(runErr, db.Close())
		}
	}()
	notifications, protector, notificationQueues, err := notificationConfig(cfg, authOptions)
	if err != nil {
		return err
	}
	queue, err := sqlqueue.New(db, database.SQLite)
	if err != nil {
		return err
	}
	a, err := app.New(&app.Options{Database: db, DatabaseDialect: database.SQLite, Cache: memorycache.New(), Queue: queue, Logger: slog.Default(), JobPayloadEncryption: protector})
	if err != nil {
		return err
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if !releaseResources || errors.Is(runErr, web.ErrHandlersRunning) {
			return
		}
		shutdownErr := a.Shutdown(ctx)
		if shutdownErr != nil {
			releaseResources = false
		}
		runErr = errors.Join(runErr, shutdownErr)
	}()
	if notifications != nil {
		if err = a.UsePlugin(notifications); err != nil {
			return err
		}
	}
	if err = a.UsePlugin(authentication, permissions); err != nil {
		return err
	}
	if err = a.RegisterMigration(&migration.Migration{MigrationName: "001_invoices", Up: []string{"CREATE TABLE invoices (id INTEGER PRIMARY KEY AUTOINCREMENT, public_id TEXT NOT NULL UNIQUE, owner_id BIGINT NOT NULL REFERENCES auth_users(id), status TEXT NOT NULL, notes TEXT NOT NULL)"}, Down: []string{"DROP TABLE invoices"}}); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err = a.Setup(ctx); err != nil {
		return err
	}
	if *migrate {
		if err = migrateQueue(ctx, queue.Migrate); err != nil {
			return err
		}
		return a.MigrateAllUp(ctx)
	}
	stopNotifications := startNotificationWorkers(ctx, stop, a, notificationQueues)
	defer func() {
		join, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		err := stopNotifications(join)
		if errors.Is(err, errNotificationWorkersRunning) {
			releaseResources = false
		}
		runErr = errors.Join(runErr, err)
	}()
	access := app.Resolve[*authorization.Service](a)
	if *seed {
		for _, name := range []string{"invoices.create", "invoices.view.own", "invoices.view.any", "invoices.update.own", "invoices.update.any"} {
			if _, err = access.CreatePermission(ctx, name, ""); err != nil && !errors.Is(err, authorization.ErrConflict) {
				return err
			}
		}
		return nil
	}
	if args := flag.Args(); len(args) > 0 {
		if args[0] != "manage" && args[0] != "cache-reset" {
			return fmt.Errorf("unknown command %q", args[0])
		}
		result, err := a.RunCommand(ctx, "authorization", args[0], args[1:]...)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(result)
	}
	httpSettings, httpErr := httpOptions(cfg)
	if httpErr != nil {
		return httpErr
	}
	site := web.New(a, web.WithOptions(httpSettings), web.WithAddress(*address), web.WithDevelopment(true))
	registerInvoices(site, db, access)
	return site.Run(ctx)
}

// registerInvoices defines an application-owned repository, policies and routes.
func registerInvoices(site *web.Server, db *sql.DB, access *authorization.Service) {
	policy := invoicePolicy{access: access}
	resource := authorization.NewResource[invoice]()
	load := func(c *web.Context) (invoice, error) {
		var v invoice
		err := db.QueryRowContext(c.Request.Context(), "SELECT public_id,(SELECT public_id FROM auth_users WHERE id=invoices.owner_id),status,notes FROM invoices WHERE public_id=?", c.Param("id")).Scan(&v.ID, &v.OwnerID, &v.Status, &v.Notes)
		if errors.Is(err, sql.ErrNoRows) {
			return invoice{}, web.Abort(404, "Invoice not found.")
		}
		return v, err
	}
	site.API("/api/invoices", func(r *web.Router) {
		r.Middleware(auth.RequireAuth(auth.BearerGuard))
		r.Post("", func(c *web.Context) error {
			var input struct {
				Notes string `json:"notes"`
			}
			if err := c.Bind(&input); err != nil {
				return err
			}
			principal, _ := auth.Current(c.Request.Context())
			v := invoice{ID: uuid.NewString(), OwnerID: principal.UserID, Status: "draft", Notes: input.Notes}
			if _, err := db.ExecContext(c.Request.Context(), "INSERT INTO invoices (public_id,owner_id,status,notes) VALUES (?,(SELECT id FROM auth_users WHERE public_id=?),?,?)", v.ID, v.OwnerID, v.Status, v.Notes); err != nil {
				return err
			}
			return c.JSON(201, v)
		}).Middleware(authorization.RequirePermission("invoices.create"))
		r.Get("/{id}", func(c *web.Context) error {
			v, _ := resource.Get(c)
			return c.JSON(200, v)
		}).Middleware(authorization.RequirePolicy(resource, load, policy.View))
		r.Patch("/{id}", func(c *web.Context) error {
			v, _ := resource.Get(c)
			var input struct {
				Notes string `json:"notes"`
			}
			if err := c.Bind(&input); err != nil {
				return err
			}
			// Recheck mutable resource state in the write to avoid updating an
			// invoice whose ownership or draft status changed after policy loading.
			result, err := db.ExecContext(c.Request.Context(), "UPDATE invoices SET notes=? WHERE public_id=? AND owner_id=(SELECT id FROM auth_users WHERE public_id=?) AND status='draft'", input.Notes, v.ID, v.OwnerID)
			if err != nil {
				return err
			}
			count, err := result.RowsAffected()
			if err != nil {
				return err
			}
			if count == 0 {
				return web.Abort(409, "Invoice changed; reload before editing.")
			}
			v.Notes = input.Notes
			return c.JSON(200, v)
		}).Middleware(authorization.RequirePolicy(resource, load, policy.Update))
	})
}
