// Package resend provides a Resend REST API client (single, scheduled, batch,
// status, cancel, audiences/contacts), mailkit.Mailer, go.laravel.com/mail.Transport,
// Standard Webhooks / Svix signature verification, typed webhook events, and a
// Laravel package.
package resend

import (
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"

	mailkit "github.com/kitze/laravel-go-mail-kit"
	"go.laravel.com/config"
)

const (
	DefaultAPIURL           = "https://api.resend.com"
	DefaultTimeout          = 15 * time.Second
	MinTimeout              = 1 * time.Second
	MaxTimeout              = 120 * time.Second
	DefaultMailerName       = "resend"
	DefaultWebhookPath      = "/webhooks/resend"
	DefaultWebhookTolerance = 300 * time.Second
	MinWebhookTolerance     = 1 * time.Second
	MaxWebhookTolerance     = 3600 * time.Second
	DefaultWebhookDedupTTL  = 24 * time.Hour
	MaxBatchEmails          = 100
)

// Config holds settings for the Resend REST client and webhook handler.
type Config struct {
	// APIKey is the Resend API key (RESEND_API_KEY), always redacted in String/LogValue.
	APIKey string
	// APIBaseURL is the Resend API base URL (RESEND_API_BASE_URL).
	APIBaseURL string
	// AllowInsecureAPIURL allows plain http:// ONLY for loopback hosts in dev/tests.
	AllowInsecureAPIURL bool
	// Timeout is the HTTP timeout clamped to 1s..=120s (default 15s).
	Timeout time.Duration
	// MailerName is the mailer name registered with Laravel (default "resend").
	MailerName string
	// FromAddress is the default sender address (bare email or RFC 5322
	// "Display Name <email@domain>"). Loaded from RESEND_FROM_ADDRESS,
	// RESEND_FROM, RESEND_FROM_EMAIL, EMAIL_FROM, or MAIL_FROM_ADDRESS.
	FromAddress string
	// FromName is the default sender display name (RESEND_FROM_NAME or
	// MAIL_FROM_NAME), applied when FromAddress does not already embed a name.
	FromName string

	// WebhooksEnabled enables POST <WebhookPath>. False by default (fail-closed 404).
	WebhooksEnabled bool
	// WebhookSecret is the Svix/Resend signing secret (whsec_<base64>), always redacted.
	WebhookSecret string
	// WebhookPath is the POST route path for webhooks (default "/webhooks/resend").
	WebhookPath string
	// WebhookTolerance is the replay window (1s..=3600s, default 300s).
	WebhookTolerance time.Duration
	// WebhookDedupTTL is the cache deduplication TTL for webhook IDs (default 24h).
	WebhookDedupTTL time.Duration
	// WebhookLockTTL is the in-flight processing lease duration for webhook
	// deliveries (default 60s). Active deliveries automatically renew the lease
	// while listeners execute.
	WebhookLockTTL time.Duration

	// HTTPClient optionally overrides the HTTP client used for API calls.
	HTTPClient *http.Client
}

// DefaultConfig returns a Config initialized with defaults and apiKey.
func DefaultConfig(apiKey string) Config {
	return Config{
		APIKey:           apiKey,
		APIBaseURL:       DefaultAPIURL,
		Timeout:          DefaultTimeout,
		MailerName:       DefaultMailerName,
		WebhookPath:      DefaultWebhookPath,
		WebhookTolerance: DefaultWebhookTolerance,
		WebhookDedupTTL:  DefaultWebhookDedupTTL,
	}
}

// ConfigFromEnv populates Config from a Laravel *config.Env.
func ConfigFromEnv(env *config.Env) Config {
	cfg := DefaultConfig("")
	if env == nil {
		return cfg
	}
	cfg.APIKey = env.String("RESEND_API_KEY", "")
	cfg.APIBaseURL = env.String("RESEND_API_BASE_URL", DefaultAPIURL)
	cfg.AllowInsecureAPIURL = env.Bool("RESEND_ALLOW_INSECURE_API_URL", false)
	cfg.Timeout = time.Duration(env.Int("RESEND_TIMEOUT_SECS", int(DefaultTimeout/time.Second))) * time.Second
	cfg.MailerName = env.String("RESEND_MAILER_NAME", DefaultMailerName)
	cfg.FromAddress = firstEnvString(env, "RESEND_FROM_ADDRESS", "RESEND_FROM", "RESEND_FROM_EMAIL", "EMAIL_FROM", "MAIL_FROM_ADDRESS")
	cfg.FromName = firstEnvString(env, "RESEND_FROM_NAME", "MAIL_FROM_NAME")

	cfg.WebhooksEnabled = env.Bool("RESEND_WEBHOOKS_ENABLED", false)
	cfg.WebhookSecret = env.String("RESEND_WEBHOOK_SECRET", "")
	cfg.WebhookPath = env.String("RESEND_WEBHOOK_PATH", DefaultWebhookPath)
	cfg.WebhookTolerance = time.Duration(env.Int("RESEND_WEBHOOK_TOLERANCE_SECONDS", int(DefaultWebhookTolerance/time.Second))) * time.Second
	cfg.WebhookDedupTTL = time.Duration(env.Int("RESEND_WEBHOOK_DEDUP_TTL_SECONDS", int(DefaultWebhookDedupTTL/time.Second))) * time.Second
	return cfg
}

func firstEnvString(env *config.Env, keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(env.String(k, "")); v != "" {
			return v
		}
	}
	return ""
}

// NormalizeFrom normalizes a sender address (bare email or "Display Name <email>")
// and optional fallback display name into a mailkit.Address.
func NormalizeFrom(address, name string) mailkit.Address {
	return mailkit.NormalizeFrom(address, name)
}

// FormatFrom normalizes address and name and returns the RFC 5322 sender header string,
// or "" when no email address is present.
func FormatFrom(address, name string) string {
	return mailkit.FormatFrom(address, name)
}

// DefaultFrom resolves FromAddress and FromName via mailkit.NormalizeFrom.
func (c Config) DefaultFrom() mailkit.Address {
	return mailkit.NormalizeFrom(c.FromAddress, c.FromName)
}

// DefaultFromString returns the RFC 5322 formatted default sender string, or "" if unset.
func (c Config) DefaultFromString() string {
	return mailkit.FormatFrom(c.FromAddress, c.FromName)
}

// String returns a redacted debug summary hiding APIKey and WebhookSecret.
func (c Config) String() string {
	apiKey := ""
	if strings.TrimSpace(c.APIKey) != "" {
		apiKey = "[REDACTED]"
	}
	whSecret := ""
	if strings.TrimSpace(c.WebhookSecret) != "" {
		whSecret = "[REDACTED]"
	}
	return fmt.Sprintf("Config{APIKey:%q, APIBaseURL:%q, AllowInsecureAPIURL:%t, Timeout:%s, MailerName:%q, FromAddress:%q, FromName:%q, WebhooksEnabled:%t, WebhookSecret:%q, WebhookPath:%q, WebhookTolerance:%s, WebhookDedupTTL:%s}",
		apiKey, sanitizeURLForDebug(c.APIBaseURL), c.AllowInsecureAPIURL, c.Timeout, c.MailerName,
		c.FromAddress, c.FromName, c.WebhooksEnabled, whSecret, c.WebhookPath, c.WebhookTolerance, c.WebhookDedupTTL)
}

// GoString implements fmt.GoStringer with secrets redacted.
func (c Config) GoString() string { return c.String() }

// LogValue implements slog.LogValuer with secrets redacted.
func (c Config) LogValue() slog.Value {
	apiKey := ""
	if strings.TrimSpace(c.APIKey) != "" {
		apiKey = "[REDACTED]"
	}
	whSecret := ""
	if strings.TrimSpace(c.WebhookSecret) != "" {
		whSecret = "[REDACTED]"
	}
	return slog.GroupValue(
		slog.String("api_key", apiKey),
		slog.String("api_base_url", sanitizeURLForDebug(c.APIBaseURL)),
		slog.String("from_address", c.FromAddress),
		slog.String("from_name", c.FromName),
		slog.Bool("webhooks_enabled", c.WebhooksEnabled),
		slog.String("webhook_secret", whSecret),
		slog.String("webhook_path", c.WebhookPath),
	)
}

// ValidateAPIKey returns the trimmed API key or ErrInvalidConfig.
func (c Config) ValidateAPIKey() (string, error) {
	key := strings.TrimSpace(c.APIKey)
	if key == "" {
		return "", fmt.Errorf("%w: RESEND_API_KEY is not configured", ErrInvalidConfig)
	}
	if strings.ContainsFunc(key, unicode.IsControl) {
		return "", fmt.Errorf("%w: RESEND_API_KEY must not contain control characters", ErrInvalidConfig)
	}
	return key, nil
}

// ValidateAPIBaseURL validates and normalizes APIBaseURL without trailing slash.
func (c Config) ValidateAPIBaseURL() (string, error) {
	raw := strings.TrimSpace(c.APIBaseURL)
	if raw == "" {
		raw = DefaultAPIURL
	}
	if strings.ContainsFunc(raw, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) {
		return "", fmt.Errorf("%w: RESEND_API_BASE_URL must not contain control characters or whitespace", ErrInvalidConfig)
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("%w: invalid RESEND_API_BASE_URL: %v", ErrInvalidConfig, err)
	}
	if parsed.User != nil {
		return "", fmt.Errorf("%w: RESEND_API_BASE_URL must not contain embedded credentials", ErrInvalidConfig)
	}
	if parsed.ForceQuery || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", fmt.Errorf("%w: RESEND_API_BASE_URL must not contain query or fragment", ErrInvalidConfig)
	}
	host := parsed.Hostname()
	if host == "" {
		return "", fmt.Errorf("%w: RESEND_API_BASE_URL must include a host", ErrInvalidConfig)
	}
	switch strings.ToLower(parsed.Scheme) {
	case "https":
	case "http":
		if !c.AllowInsecureAPIURL || !isLoopbackHost(host) {
			return "", fmt.Errorf("%w: RESEND_API_BASE_URL must use https:// (plain http:// is only allowed for loopback hosts when RESEND_ALLOW_INSECURE_API_URL=true)", ErrInvalidConfig)
		}
	default:
		return "", fmt.Errorf("%w: RESEND_API_BASE_URL scheme %q is not allowed; expected https", ErrInvalidConfig, parsed.Scheme)
	}
	return strings.TrimRight(parsed.String(), "/"), nil
}

// EffectiveTimeout returns Timeout clamped to 1s..=120s.
func (c Config) EffectiveTimeout() time.Duration {
	if c.Timeout <= 0 {
		return DefaultTimeout
	}
	if c.Timeout < MinTimeout {
		return MinTimeout
	}
	if c.Timeout > MaxTimeout {
		return MaxTimeout
	}
	return c.Timeout
}

// ValidatedTolerance returns the webhook replay tolerance or an error if outside 1s..=3600s.
func (c Config) ValidatedTolerance() (time.Duration, error) {
	tol := c.WebhookTolerance
	if tol == 0 {
		tol = DefaultWebhookTolerance
	}
	if tol < MinWebhookTolerance || tol > MaxWebhookTolerance {
		return 0, fmt.Errorf("%w: RESEND_WEBHOOK_TOLERANCE_SECONDS must be between %d and %d",
			ErrInvalidConfig, int(MinWebhookTolerance/time.Second), int(MaxWebhookTolerance/time.Second))
	}
	return tol, nil
}

// EffectiveDedupTTL returns the cache deduplication TTL for webhook deliveries,
// clamped to at least 2*tolerance+1s so replay protection covers the entire timestamp skew window.
func (c Config) EffectiveDedupTTL() time.Duration {
	ttl := c.WebhookDedupTTL
	if ttl <= 0 {
		ttl = DefaultWebhookDedupTTL
	}
	tol := c.WebhookTolerance
	if tol <= 0 {
		tol = DefaultWebhookTolerance
	} else if tol < MinWebhookTolerance {
		tol = MinWebhookTolerance
	} else if tol > MaxWebhookTolerance {
		tol = MaxWebhookTolerance
	}
	minTTL := 2*tol + time.Second
	if ttl < minTTL {
		return minTTL
	}
	return ttl
}

// EffectiveWebhookLockTTL returns the in-flight webhook lock lease TTL (default 60s).
func (c Config) EffectiveWebhookLockTTL() time.Duration {
	if c.WebhookLockTTL <= 0 {
		return webhookInFlightLockTTL
	}
	return c.WebhookLockTTL
}

// NormalizedWebhookPath validates and normalizes WebhookPath (default "/webhooks/resend").
func (c Config) NormalizedWebhookPath() (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(c.WebhookPath), "/")
	if trimmed == "" {
		return DefaultWebhookPath, nil
	}
	if !strings.HasPrefix(trimmed, "/") || len(trimmed) < 2 || strings.Contains(trimmed, "//") || strings.Contains(trimmed, "..") {
		return "", fmt.Errorf("%w: invalid RESEND_WEBHOOK_PATH %q", ErrInvalidConfig, trimmed)
	}
	return trimmed, nil
}

// NormalizedMailerName returns the validated mailer name (falling back to "resend").
func (c Config) NormalizedMailerName() string {
	trimmed := strings.TrimSpace(c.MailerName)
	if trimmed == "" || len(trimmed) > 64 {
		return DefaultMailerName
	}
	for i := 0; i < len(trimmed); i++ {
		ch := trimmed[i]
		if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_') {
			return DefaultMailerName
		}
	}
	return trimmed
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func sanitizeURLForDebug(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return "[INVALID_URL]"
	}
	if parsed.User != nil {
		parsed.User = url.User("[REDACTED]")
	}
	if parsed.RawQuery != "" {
		parsed.RawQuery = "[REDACTED]"
	}
	parsed.Fragment = ""
	return parsed.String()
}
