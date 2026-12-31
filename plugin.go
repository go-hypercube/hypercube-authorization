package authorization

import (
	"context"
	"fmt"

	"github.com/go-hypercube/go-hypercube/cmd"
	"github.com/go-hypercube/go-hypercube/plugin"
	auth "github.com/go-hypercube/hypercube-auth"
)

// Plugin registers independent authorization services, migrations and commands.
type Plugin struct {
	// options is immutable configuration supplied by the application.
	options Options
	// service is initialized during registration, before consumers boot.
	service *Service
}

// Compile-time assertions keep public plugin contracts aligned.
var (
	_ plugin.Plugin              = (*Plugin)(nil)
	_ plugin.TranslationProvider = (*Plugin)(nil)
)

// New validates configuration and constructs an explicitly registered plugin.
// Store and Users may be omitted; registration resolves them from the application.
func New(options Options) (*Plugin, error) {
	if err := options.validate(); err != nil {
		return nil, err
	}
	return &Plugin{options: options}, nil
}

// Name identifies the plugin and its migration, command and event namespace.
func (p *Plugin) Name() string { return "authorization" }

// Version returns this plugin's semantic API version.
func (p *Plugin) Version() string { return "v0.1.0" }

// Dependencies ensures account lookup and principal middleware are available first.
func (p *Plugin) Dependencies() []plugin.DependencyDesc {
	return []plugin.DependencyDesc{{ID: "auth", Version: "v0.1.0"}}
}

// Register binds the service without migrating or acquiring owned background work.
// It registers migrations only for its default SQL store; custom stores own theirs.
func (p *Plugin) Register(ctx context.Context, a *plugin.App) (*plugin.Registration, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	o := p.options
	if o.Instrumentation == nil {
		o.Instrumentation = a.Instrumentation()
	}
	registration := &plugin.Registration{}
	if o.Store == nil {
		var err error
		o.Store, err = NewSQLStore(a.DB, a.Dialect)
		if err != nil {
			return nil, err
		}
		registration.Migrations, err = Migrations(a.Dialect)
		if err != nil {
			return nil, err
		}
	}
	if o.Users == nil {
		o.Users = plugin.Resolve[auth.UserDirectory](*a)
	}
	if o.Cache == nil {
		o.Cache = a.Cache
	}
	if o.Logger == nil {
		o.Logger = a.Logger
	}
	o.Events = a.Events
	s, err := NewService(o)
	if err != nil {
		return nil, err
	}
	p.service = s
	plugin.Bind[*Service](*a, s)
	registration.Cmds = []cmd.Command{&manageCommand{service: s}, &resetCommand{service: s}}
	return registration, nil
}

// Boot validates registration; the plugin owns no workers or database connections.
func (p *Plugin) Boot(ctx context.Context, _ *plugin.App) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if p.service == nil {
		return fmt.Errorf("%w: register before boot", ErrInvalidInput)
	}
	return nil
}
