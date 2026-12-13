package resend

import (
	"context"
	"sync"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

// Package installs Resend's mailer transport, *Client service, and verified
// POST /webhooks/resend route into a Laravel application.
type Package struct {
	configure []func(*Config)
	mu        sync.RWMutex
	onEvent   func(ctx context.Context, ev *ParsedWebhookEvent) error
	cfg       Config
	client    *Client
}

// New returns a Resend laravel.Package for laravel.Options.Packages.
func New(configure ...func(*Config)) *Package {
	return &Package{configure: configure}
}

// OnWebhookEvent registers an optional callback invoked for every verified,
// non-duplicate webhook event alongside Laravel's event.Dispatch.
// Safe to call before or after Register.
func (p *Package) OnWebhookEvent(fn func(ctx context.Context, ev *ParsedWebhookEvent) error) *Package {
	p.mu.Lock()
	p.onEvent = fn
	p.mu.Unlock()
	return p
}

// Register implements laravel.Package.
func (p *Package) Register(app *laravel.Registrar) error {
	cfg := ConfigFromEnv(app.Env())
	for _, fn := range p.configure {
		if fn != nil {
			fn(&cfg)
		}
	}

	webhookPath, err := cfg.NormalizedWebhookPath()
	if err != nil {
		return err
	}

	client := NewClient(cfg)
	p.cfg = cfg
	p.client = client

	app.Services(client)
	app.Mailer(cfg.NormalizedMailerName(), client.Transport())
	app.Bare(func(route *routing.Router, _ *config.Config) {
		route.Post(webhookPath, WebhookHandler(cfg, func(ctx context.Context, ev *ParsedWebhookEvent) error {
			p.mu.RLock()
			fn := p.onEvent
			p.mu.RUnlock()
			if fn != nil {
				return fn(ctx, ev)
			}
			return nil
		})).Limits(web.Limits{Body: maxWebhookBody + 1}).Name("resend.webhook")
	})

	return nil
}

// From returns the *Client installed on ctx's Laravel application.
func From(ctx context.Context) *Client {
	return laravel.ServicesOf[*Client](ctx)
}

// Client returns the configured *Client after Register has run.
func (p *Package) Client() *Client { return p.client }

// Config returns the active Config after Register has run.
func (p *Package) Config() Config { return p.cfg }

var _ laravel.Package = (*Package)(nil)
