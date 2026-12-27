package main

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/go-hypercube/go-hypercube/app"
	"github.com/go-hypercube/go-hypercube/config"
	"github.com/go-hypercube/go-hypercube/job/payload"
	auth "github.com/go-hypercube/hypercube-auth"
	mail "github.com/go-hypercube/hypercube-mail"
	notification "github.com/go-hypercube/hypercube-notification"
	sms "github.com/go-hypercube/hypercube-sms"
)

// notificationConfig loads only enabled delivery channels and a separate queue keyring.
func notificationConfig(cfg config.Config, o auth.Options) (*notification.Plugin, *payload.Protector, notification.QueueOptions, error) {
	if !o.Email && !o.Phone {
		protector, err := payload.New(payload.Options{})
		return nil, protector, notification.QueueOptions{}, err
	}
	options, err := notification.OptionsFromConfig(cfg, notification.DefaultOptions())
	if err != nil {
		return nil, nil, notification.QueueOptions{}, err
	}
	if o.Email {
		shared, err := mail.OptionsFromConfig(cfg)
		if err != nil {
			return nil, nil, notification.QueueOptions{}, err
		}
		service, err := mail.NewService(shared)
		if err != nil {
			return nil, nil, notification.QueueOptions{}, err
		}
		channel, err := notification.NewMailChannel(notification.MailChannelOptions{Transport: service, Renderer: shared.Renderer, From: shared.From})
		if err != nil {
			return nil, nil, notification.QueueOptions{}, err
		}
		options.Channels = append(options.Channels, channel)
	}
	if o.Phone {
		shared, err := sms.OptionsFromConfig(cfg)
		if err != nil {
			return nil, nil, notification.QueueOptions{}, err
		}
		service, err := sms.NewService(shared)
		if err != nil {
			return nil, nil, notification.QueueOptions{}, err
		}
		channel, err := notification.NewSMSChannel(notification.SMSChannelOptions{Transport: service, From: shared.From})
		if err != nil {
			return nil, nil, notification.QueueOptions{}, err
		}
		options.Channels = append(options.Channels, channel)
	}
	protector, err := payload.FromConfig(cfg)
	if err != nil {
		return nil, nil, notification.QueueOptions{}, err
	}
	plugin, err := notification.New(notification.PluginOptions{Service: options})
	return plugin, protector, options.Queue, err
}

// errNotificationWorkerStopped identifies an unexpected consumer termination.
var errNotificationWorkerStopped = errors.New("notification worker stopped unexpectedly")

// errNotificationWorkersRunning retains resource ownership after a failed join.
var errNotificationWorkersRunning = errors.New("notification workers are still running")

// notificationWorker is a borrowed host whose Worker joins its owned consumers.
type notificationWorker interface {
	// Worker consumes a registered queue until cancellation or infrastructure failure.
	Worker(context.Context, app.WorkerOptions) error
}

// startNotificationWorkers owns one joined consumer per selected queue. Unexpected
// exits stop serving; a bounded stop reports whether callers must retain resources.
func startNotificationWorkers(ctx context.Context, stopServing context.CancelFunc, a notificationWorker, options notification.QueueOptions) func(context.Context) error {
	lifetime, cancel := context.WithCancel(ctx)
	queues := map[string]bool{}
	if options.Enabled {
		queues[options.QueueName] = true
		for _, name := range options.ChannelQueues {
			queues[name] = true
		}
	}
	outcomes := make([]error, len(queues))
	var workers sync.WaitGroup
	index := 0
	for name := range queues {
		slot := index
		index++
		workers.Go(func() {
			err := a.Worker(lifetime, app.WorkerOptions{QueueName: name})
			if lifetime.Err() == nil {
				outcomes[slot] = errors.Join(errNotificationWorkerStopped, err)
				stopServing()
				cancel()
			} else if err != nil && !errors.Is(err, context.Canceled) {
				outcomes[slot] = err
			}
		})
	}
	done := make(chan struct{})
	go func() { workers.Wait(); close(done) }()
	return func(ctx context.Context) error {
		cancel()
		select {
		case <-done:
			return errors.Join(outcomes...)
		case <-ctx.Done():
			return errors.Join(errNotificationWorkersRunning, ctx.Err())
		}
	}
}

// migrateQueue bounds installation of the persistent notification queue schema.
func migrateQueue(ctx context.Context, migrate func(context.Context) error) error {
	bounded, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return migrate(bounded)
}
