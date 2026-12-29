package authorization

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/go-hypercube/go-hypercube/cache"
	"github.com/go-hypercube/go-hypercube/event"
	memorycache "github.com/go-hypercube/hypercube-cache-memory"
	"github.com/stretchr/testify/require"
)

// pausedSnapshotStore delays returning an already captured, committed snapshot.
type pausedSnapshotStore struct {
	Store
	captured chan struct{}
	release  chan struct{}
	once     sync.Once
}

func (s *pausedSnapshotStore) Snapshot(ctx context.Context, user string) (Snapshot, error) {
	v, err := s.Store.Snapshot(ctx, user)
	if err != nil {
		return v, err
	}
	s.once.Do(func() {
		close(s.captured)
		select {
		case <-s.release:
		case <-ctx.Done():
		}
	})
	return v, ctx.Err()
}

func TestLateCachePopulationCannotRestoreRevokedPermission(t *testing.T) {
	f := newFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	p, err := f.service.CreatePermission(ctx, "invoices.update", "")
	require.NoError(t, err)
	require.NoError(t, f.service.GrantPermission(ctx, "alice", p.ID))
	paused := &pausedSnapshotStore{Store: f.store, captured: make(chan struct{}), release: make(chan struct{})}
	o := f.service.options
	o.Store = paused
	o.Cache = memorycache.New()
	first, err := NewService(o)
	require.NoError(t, err)
	o.Store = f.store
	o.Cache = memorycache.New()
	second, err := NewService(o)
	require.NoError(t, err)
	result := make(chan error, 1)
	go func() { result <- first.Require(ctx, "alice", "invoices.update") }()
	select {
	case <-paused.captured:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	require.NoError(t, second.RevokePermission(ctx, "alice", p.ID))
	require.ErrorIs(t, second.Require(ctx, "alice", "invoices.update"), ErrForbidden)
	close(paused.release)
	require.NoError(t, <-result, "overlapping check may finish with its original snapshot")
	require.ErrorIs(t, first.Require(ctx, "alice", "invoices.update"), ErrForbidden)
}

// unavailableStore rejects authoritative reads even if a usable cache entry exists.
type unavailableStore struct {
	Store
	failure error
}

func (s unavailableStore) Version(context.Context) (Version, error) { return Version{}, s.failure }

// faultyCache exercises cache outages and malformed snapshots using the real service.
type faultyCache struct {
	cache.Cache
	corrupt bool
}

func (c faultyCache) Get(context.Context, string) (string, error) {
	if c.corrupt {
		return "{invalid", nil
	}
	return "", errors.New("cache offline")
}

func (c faultyCache) Set(context.Context, string, string, time.Duration) error {
	return errors.New("cache offline")
}

func TestCacheFailureUsesSQLButSQLFailureNeverUsesCache(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	p, err := f.service.CreatePermission(ctx, "posts.edit", "")
	require.NoError(t, err)
	require.NoError(t, f.service.GrantPermission(ctx, "alice", p.ID))
	require.NoError(t, f.service.Require(ctx, "alice", "posts.edit"))
	failure := errors.New("primary offline")
	o := f.service.options
	o.Store = unavailableStore{Store: f.store, failure: failure}
	s, err := NewService(o)
	require.NoError(t, err)
	require.ErrorIs(t, s.Require(ctx, "alice", "posts.edit"), failure)
	for _, corrupt := range []bool{false, true} {
		o := f.service.options
		o.Cache = faultyCache{Cache: memorycache.New(), corrupt: corrupt}
		s, err = NewService(o)
		require.NoError(t, err)
		require.NoError(t, s.Require(ctx, "alice", "posts.edit"))
		require.NoError(t, s.RevokePermission(ctx, "alice", p.ID))
		require.ErrorIs(t, s.Require(ctx, "alice", "posts.edit"), ErrForbidden)
		require.NoError(t, s.GrantPermission(ctx, "alice", p.ID))
	}
}

func TestSnapshotIsolationAndManualReset(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	p, err := f.service.CreatePermission(ctx, "posts.edit", "")
	require.NoError(t, err)
	require.NoError(t, f.service.GrantPermission(ctx, "alice", p.ID))
	v, err := f.service.Inspect(ctx, "alice")
	require.NoError(t, err)
	v.Permissions[0].Name = "posts.delete"
	require.NoError(t, f.service.Require(ctx, "alice", "posts.edit"))
	require.ErrorIs(t, f.service.Require(ctx, "bob", "posts.edit"), ErrForbidden)
	_, err = f.db.ExecContext(ctx, "DELETE FROM authorization_user_permissions")
	require.NoError(t, err)
	require.NoError(t, f.service.ResetCache(ctx))
	require.ErrorIs(t, f.service.Require(ctx, "alice", "posts.edit"), ErrForbidden)
}

func TestConcurrentIncrementalGrantsDoNotLoseAssignments(t *testing.T) {
	f := newFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	ids := []string{}
	for i := 0; i < 12; i++ {
		p, err := f.service.CreatePermission(ctx, fmt.Sprintf("posts.action%d", i), "")
		require.NoError(t, err)
		ids = append(ids, p.ID)
	}
	start := make(chan struct{})
	results := make(chan error, len(ids))
	for _, id := range ids {
		go func() {
			<-start
			results <- f.service.GrantPermission(ctx, "alice", id)
		}()
	}
	close(start)
	for range ids {
		require.NoError(t, <-results)
	}
	v, err := f.service.Inspect(ctx, "alice")
	require.NoError(t, err)
	require.Len(t, v.DirectPermissions, len(ids))
}

// retryingStore deliberately rolls back a successful callback before replaying it.
type retryingStore struct {
	Store
	reject bool
}

func (s retryingStore) Transact(ctx context.Context, fn func(Repository) error) error {
	rollback := errors.New("injected rollback")
	err := s.Store.Transact(ctx, func(r Repository) error {
		if e := fn(r); e != nil {
			return e
		}
		return rollback
	})
	if !errors.Is(err, rollback) {
		return err
	}
	if s.reject {
		return rollback
	}
	return s.Store.Transact(ctx, fn)
}

func TestMutationEventsFollowCommitAndDoNotRepeatOnRetry(t *testing.T) {
	bus, err := event.New(event.Options{})
	require.NoError(t, err)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		require.NoError(t, bus.Close(ctx))
	})
	f := newFixture(t, func(o *Options) { o.Events = bus.Client("authorization") })
	var got []Event
	sub, err := event.Subscribe[Event](bus.Client("observer"), event.ListenerOptions{Name: "audit"}, func(ctx context.Context, e Event) error {
		var count int
		if err := f.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM authorization_roles WHERE public_id=?", e.RoleID).Scan(&count); err != nil {
			return err
		}
		if count != 1 {
			return errors.New("event preceded commit")
		}
		got = append(got, e)
		return nil
	})
	require.NoError(t, err)
	o := f.service.options
	o.Store = retryingStore{Store: f.store}
	s, err := NewService(o)
	require.NoError(t, err)
	r, err := s.CreateRole(WithActor(t.Context(), "alice"), "auditor", "")
	require.NoError(t, err)
	o.Store = retryingStore{Store: f.store, reject: true}
	broken, err := NewService(o)
	require.NoError(t, err)
	_, err = broken.CreateRole(t.Context(), "rolled-back", "")
	require.Error(t, err)
	require.NoError(t, sub.Flush(t.Context()))
	require.Zero(t, sub.Stats().Errors)
	require.Len(t, got, 1)
	require.Equal(t, r.ID, got[0].RoleID)
	require.Equal(t, "alice", got[0].ActorID)
	roles, err := f.service.Roles(t.Context())
	require.NoError(t, err)
	require.Len(t, roles, 1)
}
