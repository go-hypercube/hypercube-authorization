# Hypercube Authorization

Optional roles, permissions and typed resource policies for Hypercube. This is
the independent `github.com/go-hypercube/hypercube-authorization` module; its root
package is `authorization`. It uses the extracted `hypercube-auth` plugin.

## Register the plugin

```go
import (
    auth "github.com/go-hypercube/hypercube-auth"
    "github.com/go-hypercube/hypercube-authorization"
)

authentication, err := auth.New(authOptions)
// Handle err.
options := authorization.DefaultOptions()
options.CachePrefix = "billing-app"
permissions, err := authorization.New(options)
// Handle err.
err = application.UsePlugin(authentication, permissions)
```

Handle every constructor/registration error. Register before `Setup`, then run
`MigrateAllUp` as an explicit deployment step before serving. Registering and
booting never migrate, create default roles or grant anyone access. Plugin name
is `authorization`, version `v0.1.0`, with dependency `auth` >= `v0.1.0` in the same
major version. The framework never imports this module.

Start with `DefaultOptions()` for both constructors; zero-value options are invalid.
When `Options.Store` is omitted, the plugin creates a SQL store using the
application's database/dialect and registers its migrations for explicit execution.
Set `Options.Store` to replace persistence and manage that store's migrations.
The plugin resolves `auth.UserDirectory` for assignment validation when
`Options.Users` is omitted, inherits the application's cache and scoped logger
when omitted, and always uses the application's event client. It binds `*Service`.

Standalone `NewService(options)` requires both `options.Store` and `options.Users`:

```go
options := authorization.DefaultOptions()
options.Store = store
options.Users = users // An auth.UserDirectory.
access, err := authorization.NewService(options)
// Handle err.
```

Standalone cache/events are optional, and a nil logger uses `slog.Default()`.
Callers own the store, connections, cache and event bus. Neither constructor
migrates storage or starts background workers.

## Manage roles and permissions

```go
access := app.Resolve[*authorization.Service](application)
role, err := access.CreateRole(ctx, "accountant", "Billing staff")
permission, err := access.CreatePermission(ctx, "invoices.update.any", "Edit invoices")
err = access.GrantRolePermission(ctx, role.ID, permission.ID)
err = access.AssignRole(ctx, userID, role.ID)
allowed, err := access.Can(ctx, userID, "invoices.update.any")
err = access.Require(ctx, userID, "invoices.update.any")
```

These snippets omit error handling for brevity: stop on errors before using
results. Every operation accepts a cancellable `context.Context`.

- Roles and permissions have immutable UUIDs and unique, case-sensitive names.
  Use IDs for assignments and names for checks. Role/permission update retains ID.
- User IDs must exactly match the account ID returned by `auth.UserDirectory`;
  aliases, alternate casing and empty directory IDs are rejected. Identifiers and
  role names must be valid UTF-8, keeping database and cache comparisons consistent.
- Multiple roles and direct grants combine by union. Removing a direct grant
  does not revoke a permission inherited from a role. No nested roles or deny rules.
- `SyncRoles`, `SyncPermissions` and `SyncRolePermissions` validate every reference
  and replace the entire set atomically; an empty slice clears it. Duplicate
  assignments/revocations are idempotent. Deletion removes dependent assignments.
- `CanAny`, `CanAll`, `RequireAny`, `RequireAll`, `HasRole`, `HasAnyRole` and
  `HasAllRoles` use one fresh snapshot per invocation. Empty requirements are errors.
- `Inspect` returns detached literal roles, direct grants, effective grants,
  catalog and version. Lists are ordered by name independently of SQL collation.
- Management methods are trusted server APIs, not self-authorizing HTTP endpoints.
  The application must authorize who may invoke them. `WithActor` adds audit
  metadata only; it never authenticates or authorizes the caller.

`errors.Is` distinguishes `ErrUnauthenticated`, `ErrForbidden`, `ErrNotFound`,
`ErrConflict`, and `ErrInvalidInput`. Storage failures retain their underlying
errors. `Can` returns `(false, nil)` for a missing grant or unknown concrete name;
operational errors must not be ignored.

## Typed policies and middleware

Policies are normal application methods matching
`func(context.Context, string, T) error`. The string is the authenticated user ID.
They work directly in services/jobs as well as HTTP. No reflection or discovery.

```go
resource := authorization.NewResource[Invoice]()
r.Patch("/invoices/{id}", updateInvoice(resource)).Middleware(
    auth.RequireAuth(auth.BearerGuard),
    authorization.RequirePolicy(resource, loadInvoice, invoicePolicy.Update),
)
```

The loader receives `*web.Context` and returns `(Invoice, error)`. The policy
receives the request context, user ID and loaded invoice. It returns nil to allow,
`ErrForbidden` to deny, or an operational error. The handler uses `resource.Get(c)`
to reuse the authorized value. Distinct handles safely carry values of the same
Go type. A resource is exposed only after successful authorization.

For ownership, a policy can first require draft status, then allow
`invoices.update.any`, otherwise require matching owner plus
`invoices.update.own`. Recheck mutable ownership/status during the final database
write, or use an appropriate domain transaction; middleware cannot make a later
write atomic with its earlier read.

Use `RequirePermission`, `RequireAnyPermission`, `RequireAllPermissions`,
`RequireRole`, `RequireAnyRole`, or `RequireAllRoles` for route requirements.
Always place auth middleware first. Browser and bearer guards use the same user
grants. No tenant parameters, tenant membership or guard-specific catalogs exist.

Anonymous requests return 401; denials 403. A loader can return `web.Abort(404, ...)`.
Unexpected failures remain 500. Plugin-owned English/Arabic messages use the
framework translator and respect application overrides. Override
`authorization.authentication_required` or `authorization.forbidden`.
Standalone translator composition can use `Catalogs()` with `WithDefaults`.

## Super-admins and wildcards

`options.SuperAdminRole = "platform-admin"` explicitly enables permission bypass
for that literal role. Resource policies still execute. A paid invoice can remain
uneditable even for an admin. Policies may explicitly call `IsSuperAdmin` for
additional overrides. Role queries and `Inspect` always report actual assignments.
Unknown concrete permission names still deny; no role is privileged by default.

Set `options.Wildcards = true` to enable explicitly registered patterns:

| Grant | Matches | Does not match |
|---|---|---|
| `invoices.*` | `invoices.view`, `invoices.update.own` | `invoices`, `invoice.view` |
| `posts.*.own` | `posts.update.own` | `posts.update.any`, `posts.update.extra.own` |
| `*` | Every registered concrete permission | Unknown permissions |

Create both the grant pattern and concrete permission catalog entries before use.
Checks require concrete names, not patterns. Matching is case-sensitive; no
implicit prefix grants, substring globs or comma expressions are supported.

## Cache consistency and events

Every effective mutation commits a new revision with the records. Each permission
check reads the revision from the primary database before using a cached snapshot.
Snapshot keys include the configured prefix, a unique installation ID, user and
revision. Old snapshots cannot authorize checks beginning after committed
revocations, even with separate memory caches or a delayed old cache fill.
Already-running checks may finish using their original snapshot.

The default five-minute TTL only bounds retention; it does not determine freshness.
Cache failures/corrupt entries use SQL. SQL failures never authorize from stale
cache. Resource policy results are never cached. Read replicas with lag are not
supported as the authority. Set a distinct `CachePrefix` for each application.

Use service mutation APIs. If you modify authorization rows directly, call
`ResetCache(ctx)` before declaring the change effective. Reset advances the
authoritative revision without scanning cache keys. Schema recreation generates
a new cache identity.

Subscribe to `authorization.Event` for immutable, credential-free notifications
after commit. It includes actor when supplied, affected identifiers, revision and
time. Retries do not duplicate events; rollbacks publish nothing. The existing
event bus and structured logs are best effort, not durable auditing. Cache
correctness does not depend on event delivery.

Custom stores must enforce serializable writes, reset callback-local state on
retries, and atomically change the revision with every effective mutation. Snapshot
must read version/catalog/grants consistently and return detached slices. No
external side effects belong inside retryable repository callbacks.

## Management and runnable invoice example

Core `app.RunCommand` accepts variadic arguments; commands read detached
`cmd.App.Args()`. This module registers `authorization/manage` and
`authorization/cache-reset`. No global arguments or process exits occur inside
plugin commands.

Copy `examples/invoices/.env.example` to `.env`, replace its two keys with separate
values from `openssl rand -base64 32`, and configure SMTP for signup delivery.

```sh
go run ./examples/invoices -migrate
go run ./examples/invoices -seed-permissions
go run ./examples/invoices manage permission list
go run ./examples/invoices manage role create --name accountant
go run ./examples/invoices manage role grant --id ROLE_ID --permission PERMISSION_ID
go run ./examples/invoices manage user assign-role --user USER_ID --role ROLE_ID
go run ./examples/invoices manage user inspect --user USER_ID
go run ./examples/invoices cache-reset
go run ./examples/invoices
```

The server listens at `127.0.0.1:8080`, with auth UI at `/auth/register` and API
invoice routes at `/api/invoices`. Obtain a bearer token through `/api/auth/login`.
Signup grants no invoice permissions. Permission seeding is explicit and grants
nobody access. The example's memory cache/rate limiter are single-process;
production applications can choose existing shared framework drivers. Development
HTTP settings are for this local example.

Management operations:

| Target | Operations | Inputs |
|---|---|---|
| `role` | `create`, `list`, `get`, `update`, `delete` | `--name`, `--description`, `--id` as appropriate |
| `permission` | `create`, `list`, `get`, `update`, `delete` | Same record inputs |
| `role` | `permissions`, `grant`, `revoke`, `sync-permissions` | `--id`, `--permission` or `--permissions` |
| `user` | `assign-role`, `remove-role`, `sync-roles` | `--user`, `--role` or `--roles` |
| `user` | `grant`, `revoke`, `sync-permissions`, `inspect` | `--user`, `--permission` or `--permissions` |

Plural ID flags are comma-separated. Sync requires the plural flag explicitly;
`--roles ''` intentionally clears all roles. Unknown flags are rejected. `--actor`
adds trusted audit metadata to management operations.

## Development and verification

Keep this repository beside `go-hypercube`, `hypercube-auth` and the four
`hypercube-ratelimiter-*` repositories used by local module replacements. The
Redis/Valkey replacements are needed when `go mod tidy` examines auth's tests;
authorization does not itself require those drivers. Pin published dependency
versions and remove development replacements before releasing this module.

```sh
go mod tidy
make fmt
make test
make lint
go test -race ./...
POSTGRES_DSN='postgres://hypercube:localtest@127.0.0.1:15432/hypercube_test?sslmode=disable' \
MYSQL_DSN='hypercube:localtest@tcp(127.0.0.1:13306)/hypercube_test?parseTime=true&loc=UTC' \
go test -race -count=1 ./...
```

Use dedicated test databases without authorization tables. Integration tests
create/drop only tables they successfully created. Missing DSNs skip the real
Postgres/MySQL cases; SQLite, auth integration and cache-race tests always run.
CI configures both SQL services. The workspace `test-all.sh` includes this module.

There is no administration UI, public management endpoint, durable audit store,
policy engine dependency, tenancy or Spatie API compatibility layer.

Shared application cache and queue are optional. Injected resources remain caller-owned. Authorization can run without caching.

Local CI compatibility: run `make ci-check` before pushing changes. See
[local CI checks](docs/local-ci.md) for prerequisites, full tests, and logs.

## SQL row identities during development

Framework and bundled example tables use a database-generated signed 64-bit `id`
primary key. PostgreSQL uses `BIGINT GENERATED ALWAYS AS IDENTITY`, MySQL uses
`BIGINT AUTO_INCREMENT`, and SQLite uses `INTEGER PRIMARY KEY AUTOINCREMENT`.
Public UUIDs and opaque record identifiers remain unique secondary identifiers
(`public_id`); derived hashes use named lookup columns. Internal relationships
use numeric foreign keys. Standalone authorization subjects and notification
recipients remain external strings. Public Go fields, routes, and JSON IDs keep
their existing meaning. Notification pagination still orders by public delivery ID.

These initial schemas replace the development schemas; no backfill is provided.
Before using them with an existing development database, deliberately reset or
recreate that disposable database and reapply migrations and seeders. Back up any
needed data first. Startup does not automatically erase or convert existing data.
Generated IDs increase for successful sequential inserts, but need not be gapless
or reflect transaction commit order. Upserts retain the existing numeric identity.

## Developer workbench

Call `RegisterInspector(inspector)` before application setup to register this
module's typed event adapter. Construct the inspector before the app and call
`inspector.Attach(app)` before `Setup`. The workbench requires an application
redactor and explicit route authorization; see the core `inspect` package.

Permission, role, super-admin and resource-policy decisions publish bounded scalar
metadata through `DecisionEvent`. These observations preserve allow/deny and error
behavior and never retain resource values. Existing committed-change events remain
post-commit and include their committed revision. The inspector adapter applies
application redaction to subjects, names and failure text before storage.
