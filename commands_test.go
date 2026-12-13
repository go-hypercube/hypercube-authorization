package authorization

import (
	"testing"

	"github.com/go-hypercube/go-hypercube/cmd"
	"github.com/stretchr/testify/require"
)

func TestManagementCommands(t *testing.T) {
	f := newFixture(t)
	command := &manageCommand{service: f.service}
	run := func(args ...string) (any, error) {
		return command.Run(t.Context(), cmd.NewAppForCmd(&cmd.Options{Args: args}))
	}
	result, err := run("role", "create", "--name", "writer")
	require.NoError(t, err)
	role := result.(Role)
	result, err = run("permission", "create", "--name", "posts.edit")
	require.NoError(t, err)
	permission := result.(Permission)
	_, err = run("role", "grant", "--id", role.ID, "--permission", permission.ID)
	require.NoError(t, err)
	_, err = run("user", "assign-role", "--user", "alice", "--role", role.ID)
	require.NoError(t, err)
	require.NoError(t, f.service.Require(t.Context(), "alice", "posts.edit"))
	_, err = run("user", "sync-roles", "--user", "alice")
	require.ErrorIs(t, err, ErrInvalidInput)
	require.NoError(t, f.service.Require(t.Context(), "alice", "posts.edit"))
	_, err = run("user", "sync-roles", "--user", "alice", "--roles", "")
	require.NoError(t, err)
	require.ErrorIs(t, f.service.Require(t.Context(), "alice", "posts.edit"), ErrForbidden)
	_, err = run("user", "grant", "--user", "alice", "--permission", permission.ID)
	require.NoError(t, err)
	result, err = run("user", "inspect", "--user", "alice")
	require.NoError(t, err)
	require.Len(t, result.(Snapshot).Permissions, 1)
	for _, args := range [][]string{{}, {"unknown", "list"}, {"role", "delete"}, {"role", "create", "--name", "x", "--user", "alice"}, {"user", "sync-permissions", "--user", "alice", "--permissions", ",bad"}} {
		_, err = run(args...)
		require.Error(t, err, args)
	}
	reset := &resetCommand{service: f.service}
	before, err := f.store.Version(t.Context())
	require.NoError(t, err)
	_, err = reset.Run(t.Context(), cmd.NewAppForCmd(&cmd.Options{}))
	require.NoError(t, err)
	after, err := f.store.Version(t.Context())
	require.NoError(t, err)
	require.NotEqual(t, before.Revision, after.Revision)
}

func TestRegisteredManagementCommandUsesFrameworkArguments(t *testing.T) {
	w := newWebFixture(t, false)
	result, err := w.application.RunCommand(t.Context(), "authorization", "manage", "role", "create", "--name", "reviewer")
	require.NoError(t, err)
	require.Equal(t, "reviewer", result.(Role).Name)
}
