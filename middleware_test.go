package authorization

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/go-hypercube/go-hypercube/app"
	"github.com/go-hypercube/go-hypercube/config"
	"github.com/go-hypercube/go-hypercube/database"
	"github.com/go-hypercube/go-hypercube/i18n"
	"github.com/go-hypercube/go-hypercube/job/payload"
	"github.com/go-hypercube/go-hypercube/ratelimiter"
	"github.com/go-hypercube/go-hypercube/web"
	auth "github.com/go-hypercube/hypercube-auth"
	memorycache "github.com/go-hypercube/hypercube-cache-memory"
	mail "github.com/go-hypercube/hypercube-mail"
	notification "github.com/go-hypercube/hypercube-notification"
	memoryqueue "github.com/go-hypercube/hypercube-queue-memory"
	memorylimit "github.com/go-hypercube/hypercube-ratelimiter-memory"
	"github.com/stretchr/testify/require"
)

// testHasher makes auth integration deterministic without expensive password work.
type testHasher struct{}

func (testHasher) Hash(_ context.Context, p string) (string, error) {
	h := sha256.Sum256([]byte(p))
	return hex.EncodeToString(h[:]), nil
}

func (h testHasher) Verify(ctx context.Context, p, hash string) (bool, error) {
	v, err := h.Hash(ctx, p)
	return v == hash, err
}
func (testHasher) NeedsRehash(string) bool { return false }

// testInvoice is application-owned; authorization neither discovers nor stores it.
type testInvoice struct{ ID, Owner, Status string }

// webFixture uses the actual extracted auth plugin and HTTP server.
type webFixture struct {
	*fixture
	application    *app.App
	access         *Service
	authentication *auth.Service
	handler        http.Handler
	userID, token  string
	loads          *int
}

func newWebFixture(t *testing.T, override bool) *webFixture {
	t.Helper()
	f := newFixture(t)
	migrations, err := auth.Migrations(database.SQLite)
	require.NoError(t, err)
	for _, m := range migrations {
		for _, q := range m.Up {
			_, err = f.db.ExecContext(t.Context(), q)
			require.NoError(t, err)
		}
	}
	authStore, err := auth.NewSQLStore(f.db, database.SQLite)
	require.NoError(t, err)
	messages := make(chan auth.Message, 8)
	ao := auth.DefaultOptions()
	ao.Store = authStore
	ao.Hasher = testHasher{}
	ao.Keys = map[string][]byte{"one": []byte(strings.Repeat("k", 32))}
	ao.ActiveKey = "one"
	ao.MailTemplate = func(m auth.Message) (string, string) { messages <- m; return "Auth code", m.Code }
	mailChannel, err := notification.NewMailChannel(notification.MailChannelOptions{From: mail.Address{Address: "auth@example.com"}, Transport: mail.TransportFunc(func(context.Context, mail.Message) error { return nil })})
	require.NoError(t, err)
	notifications, err := notification.New(notification.PluginOptions{Service: notification.Options{Channels: []notification.Channel{mailChannel}, Queue: notification.QueueOptions{Enabled: true}}})
	require.NoError(t, err)
	protector, err := payload.New(payload.Options{ActiveKeyID: "test", Keys: map[string][]byte{"test": []byte(strings.Repeat("q", 32))}})
	require.NoError(t, err)
	ao.NewRateLimiter = func(_ string, p ratelimiter.Policy) (ratelimiter.Limiter, error) { return memorylimit.New(p) }
	ap, err := auth.New(ao)
	require.NoError(t, err)
	o := DefaultOptions()
	o.Store = f.store
	o.SuperAdminRole = "root"
	zp, err := New(o)
	require.NoError(t, err)
	cfg, err := config.NewEnvConfigFromString("")
	require.NoError(t, err)
	translator, err := i18n.New(i18n.Options{})
	require.NoError(t, err)
	if override {
		translator, err = i18n.New(i18n.Options{Catalogs: fstest.MapFS{"ar.json": {Data: []byte(`{"authorization.forbidden":"رسالة التطبيق"}`)}}})
		require.NoError(t, err)
	}
	a, err := app.New(&app.Options{Config: cfg, Database: f.db, DatabaseDialect: database.SQLite, Cache: memorycache.New(), Queue: memoryqueue.New(), Logger: f.service.options.Logger, Translator: translator, JobPayloadEncryption: protector})
	require.NoError(t, err)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		require.NoError(t, a.Shutdown(ctx))
	})
	require.NoError(t, a.UsePlugin(zp, ap, notifications))
	wf := &webFixture{fixture: f, application: a}
	resource := NewResource[testInvoice]()
	other := NewResource[testInvoice]()
	nilResource := NewResource[any]()
	loads := 0
	wf.loads = &loads
	loader := func(c *web.Context) (testInvoice, error) {
		loads++
		switch c.Param("id") {
		case "missing":
			return testInvoice{}, web.Abort(404, "missing invoice")
		case "error":
			return testInvoice{}, fmt.Errorf("database unavailable")
		}
		status := "draft"
		if c.Param("id") == "paid" {
			status = "paid"
		}
		return testInvoice{c.Param("id"), wf.userID, status}, nil
	}
	policy := func(ctx context.Context, user string, v testInvoice) error {
		if v.Owner != user || v.Status != "draft" {
			return ErrForbidden
		}
		return wf.access.Require(ctx, user, "invoices.update")
	}
	site := web.New(a, web.WithCSRFKey([]byte(strings.Repeat("c", 32))), web.WithDevelopment(true))
	site.API("/test", func(r *web.Router) {
		r.Get("/nil-resource", func(c *web.Context) error {
			value, ok := nilResource.Get(c)
			if !ok || value != nil {
				return fmt.Errorf("nil resource did not retain its typed handle")
			}
			return c.Text(200, "allowed")
		}).Middleware(auth.RequireAuth(auth.BearerGuard), RequirePolicy(nilResource, func(*web.Context) (any, error) { return nil, nil }, func(context.Context, string, any) error { return nil }))
		r.Get("/permission", func(c *web.Context) error { return c.Text(200, "allowed") }).Middleware(auth.RequireAuth(auth.BearerGuard), RequirePermission("invoices.update"))
		r.Get("/invoice/{id}", func(c *web.Context) error {
			value, ok := resource.Get(c)
			if !ok {
				return fmt.Errorf("resource unavailable")
			}
			if _, ok = other.Get(c); ok {
				return fmt.Errorf("resource handle collision")
			}
			return c.JSON(200, value)
		}).Middleware(auth.RequireAuth(auth.BearerGuard), RequirePolicy(resource, loader, policy))
		r.Get("/role", func(c *web.Context) error { return c.Text(200, "role") }).Middleware(auth.RequireAuth(auth.BearerGuard), RequireRole("accountant"))
	})
	site.Web(func(r *web.Router) {
		r.Get("/browser", func(c *web.Context) error { return c.Text(200, "allowed") }).Middleware(auth.RequireAuth(auth.SessionGuard), RequirePermission("invoices.update"))
	})
	wf.handler, err = site.Handler(t.Context())
	require.NoError(t, err)
	wf.access = app.Resolve[*Service](a)
	wf.authentication = app.Resolve[*auth.Service](a)
	challenge, err := wf.authentication.BeginRegistration(t.Context(), auth.Email, "alice@example.com", "ip")
	require.NoError(t, err)
	var message auth.Message
	select {
	case message = <-messages:
	case <-time.After(3 * time.Second):
		t.Fatal("auth delivery did not complete")
	}
	result, err := wf.authentication.CompleteRegistration(t.Context(), challenge, message.Code, "a sufficiently long password", auth.LoginOptions{Guard: auth.BearerGuard, IP: "ip"})
	require.NoError(t, err)
	wf.userID = result.Principal.UserID
	wf.token = result.Tokens.AccessToken
	_, err = wf.access.CreatePermission(t.Context(), "invoices.update", "")
	require.NoError(t, err)
	return wf
}

func (w *webFixture) get(t *testing.T, path, token, locale string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Accept-Language", locale)
	rec := httptest.NewRecorder()
	w.handler.ServeHTTP(rec, req)
	return rec
}

func TestMiddlewareAndPoliciesWithExtractedAuth(t *testing.T) {
	w := newWebFixture(t, false)
	require.Equal(t, 401, w.get(t, "/test/permission", "", "en").Code)
	denied := w.get(t, "/test/permission", w.token, "ar")
	require.Equal(t, 403, denied.Code)
	require.Contains(t, denied.Body.String(), "غير مسموح")
	permissions, err := w.access.Permissions(t.Context())
	require.NoError(t, err)
	require.NoError(t, w.access.GrantPermission(t.Context(), w.userID, permissions[0].ID))
	require.Equal(t, 200, w.get(t, "/test/permission", w.token, "en").Code)
	rec := w.get(t, "/test/invoice/draft", w.token, "en")
	require.Equal(t, 200, rec.Code, rec.Body.String())
	require.Equal(t, 1, *w.loads)
	require.Equal(t, 403, w.get(t, "/test/invoice/paid", w.token, "en").Code)
	require.Equal(t, 404, w.get(t, "/test/invoice/missing", w.token, "en").Code)
	require.Equal(t, 500, w.get(t, "/test/invoice/error", w.token, "en").Code)
	r, err := w.access.CreateRole(t.Context(), "root", "")
	require.NoError(t, err)
	require.NoError(t, w.access.AssignRole(t.Context(), w.userID, r.ID))
	require.NoError(t, w.access.RevokePermission(t.Context(), w.userID, permissions[0].ID))
	require.Equal(t, 200, w.get(t, "/test/permission", w.token, "en").Code)
	require.Equal(t, 403, w.get(t, "/test/invoice/paid", w.token, "en").Code)
	require.Equal(t, 403, w.get(t, "/test/role", w.token, "en").Code)
	require.NoError(t, w.access.RemoveRole(t.Context(), w.userID, r.ID))
	require.Equal(t, 403, w.get(t, "/test/permission", w.token, "en").Code)
}

func TestApplicationTranslationOverride(t *testing.T) {
	w := newWebFixture(t, true)
	rec := w.get(t, "/test/permission", w.token, "ar")
	require.Equal(t, 403, rec.Code)
	require.Contains(t, rec.Body.String(), "رسالة التطبيق")
}

func TestPolicySupportsAnAuthorizedNilInterfaceResource(t *testing.T) {
	w := newWebFixture(t, false)
	rec := w.get(t, "/test/nil-resource", w.token, "en")
	require.Equal(t, 200, rec.Code, rec.Body.String())
}

func TestBrowserAndBearerSharePermissions(t *testing.T) {
	w := newWebFixture(t, false)
	baseURL := "https://authorization.example"
	client := &http.Client{Transport: handlerTransport{handler: w.handler}}
	client.Jar, _ = cookiejar.New(nil)
	response, err := client.Get(baseURL + "/auth/csrf")
	require.NoError(t, err)
	var csrf struct {
		Token string `json:"csrf_token"`
	}
	require.NoError(t, json.NewDecoder(response.Body).Decode(&csrf))
	require.NoError(t, response.Body.Close())
	request, err := http.NewRequest(http.MethodPost, baseURL+"/auth/login", bytes.NewBufferString(`{"kind":"email","value":"alice@example.com","password":"a sufficiently long password"}`))
	require.NoError(t, err)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", csrf.Token)
	request.Header.Set("Referer", baseURL+"/auth/login")
	response, err = client.Do(request)
	require.NoError(t, err)
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	require.NoError(t, response.Body.Close())
	require.Equal(t, 200, response.StatusCode, string(body))
	response, err = client.Get(baseURL + "/browser")
	require.NoError(t, err)
	require.Equal(t, 403, response.StatusCode)
	require.NoError(t, response.Body.Close())
	permissions, err := w.access.Permissions(t.Context())
	require.NoError(t, err)
	require.NoError(t, w.access.GrantPermission(t.Context(), w.userID, permissions[0].ID))
	response, err = client.Get(baseURL + "/browser")
	require.NoError(t, err)
	require.Equal(t, 200, response.StatusCode)
	require.NoError(t, response.Body.Close())
	require.Equal(t, 200, w.get(t, "/test/permission", w.token, "en").Code)
}

// handlerTransport drives real HTTP cookie/CSRF/session behavior without a socket.
type handlerTransport struct{ handler http.Handler }

func (h handlerTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	incoming := httptest.NewRequestWithContext(request.Context(), request.Method, request.URL.String(), request.Body)
	incoming.Header = request.Header.Clone()
	recorder := httptest.NewRecorder()
	h.handler.ServeHTTP(recorder, incoming)
	response := recorder.Result()
	response.Request = request
	return response, nil
}
