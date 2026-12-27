package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/go-hypercube/go-hypercube/app"
	notification "github.com/go-hypercube/hypercube-notification"
)

// scriptedNotificationWorker supplies controlled worker lifetime outcomes.
type scriptedNotificationWorker struct {
	// run executes one owned queue consumer.
	run func(context.Context, app.WorkerOptions) error
}

// Worker executes the configured lifetime script.
func (w scriptedNotificationWorker) Worker(ctx context.Context, o app.WorkerOptions) error {
	return w.run(ctx, o)
}

// TestNotificationWorkerFailureStopsServing propagates both failed and unexpected clean exits.
func TestNotificationWorkerFailureStopsServing(t *testing.T) {
	cause := errors.New("worker failure")
	for _, outcome := range []error{nil, cause} {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		worker := scriptedNotificationWorker{run: func(context.Context, app.WorkerOptions) error { return outcome }}
		stop := startNotificationWorkers(ctx, cancel, worker, notification.QueueOptions{Enabled: true, QueueName: "mail"})
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
			t.Fatal("worker exit did not stop serving")
		}
		join, release := context.WithTimeout(t.Context(), time.Second)
		err := stop(join)
		release()
		if !errors.Is(err, errNotificationWorkerStopped) {
			t.Fatal("unexpected exit was concealed", err)
		}
		if outcome != nil && !errors.Is(err, cause) {
			t.Fatal("worker error identity lost", err)
		}
	}
}

// TestNotificationWorkerJoinTimeoutRetainsOwnership rejects false completion until borrowers return.
func TestNotificationWorkerJoinTimeoutRetainsOwnership(t *testing.T) {
	entered, canceled, release := make(chan struct{}), make(chan struct{}), make(chan struct{})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	worker := scriptedNotificationWorker{run: func(ctx context.Context, _ app.WorkerOptions) error {
		close(entered)
		<-ctx.Done()
		close(canceled)
		<-release
		return nil
	}}
	stop := startNotificationWorkers(ctx, cancel, worker, notification.QueueOptions{Enabled: true, QueueName: "mail"})
	select {
	case <-entered:
	case <-time.After(time.Second):
		close(release)
		t.Fatal("worker did not start")
	}
	join, expire := context.WithCancel(t.Context())
	expire()
	err := stop(join)
	if !errors.Is(err, errNotificationWorkersRunning) || !errors.Is(err, context.Canceled) {
		t.Error("unjoined worker reported stopped", err)
	}
	select {
	case <-canceled:
	case <-time.After(time.Second):
		close(release)
		t.Fatal("worker did not observe cancellation")
	}
	close(release)
	bounded, finish := context.WithTimeout(t.Context(), time.Second)
	defer finish()
	if err := stop(bounded); err != nil {
		t.Fatal(err)
	}
}
