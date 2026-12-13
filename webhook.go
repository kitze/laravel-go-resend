package resend

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"go.laravel.com/cache"
	"go.laravel.com/date"
	"go.laravel.com/event"
	"go.laravel.com/web"
)

// WebhookError represents a Resend/Svix webhook verification or payload error
// carrying the appropriate HTTP status code for Laravel web responses.
type WebhookError struct {
	Code    string
	Message string
	Status  int
}

func (e *WebhookError) Error() string   { return e.Message }
func (e *WebhookError) StatusCode() int { return e.Status }

// Sentinel WebhookError values matching Standard Webhooks HTTP semantics.
var (
	ErrWebhookDisabled         = &WebhookError{Code: "webhook_disabled", Message: "Resend webhooks are disabled.", Status: http.StatusNotFound}
	ErrWebhookUnconfigured     = &WebhookError{Code: "webhook_unconfigured", Message: "Resend webhook secret or tolerance is invalid or not configured.", Status: http.StatusServiceUnavailable}
	ErrWebhookMissingHeaders   = &WebhookError{Code: "missing_headers", Message: "Missing required Svix / Standard Webhooks headers.", Status: http.StatusBadRequest}
	ErrWebhookInvalidTimestamp = &WebhookError{Code: "invalid_timestamp", Message: "Webhook timestamp is invalid or outside the allowed replay window.", Status: http.StatusBadRequest}
	ErrWebhookInvalidSignature = &WebhookError{Code: "invalid_signature", Message: "Webhook signature verification failed.", Status: http.StatusUnauthorized}
	ErrWebhookInvalidPayload   = &WebhookError{Code: "invalid_payload", Message: "Webhook body is not valid JSON.", Status: http.StatusBadRequest}
	ErrWebhookPayloadTooLarge  = &WebhookError{Code: "payload_too_large", Message: "Webhook body exceeds maximum allowed size.", Status: http.StatusRequestEntityTooLarge}
	ErrWebhookInvalidEventData = &WebhookError{Code: "invalid_event_data", Message: "Webhook payload is missing required fields for this event type.", Status: http.StatusUnprocessableEntity}
	ErrWebhookInProgress       = &WebhookError{Code: "webhook_in_progress", Message: "Webhook delivery is currently being processed.", Status: http.StatusServiceUnavailable}
)

const (
	webhookInFlightLockTTL = 60 * time.Second
	maxWebhookBody         = 4 << 20
)

// VerifiedWebhook holds the verified Standard Webhooks / Svix delivery metadata.
type VerifiedWebhook struct {
	ID           string
	Timestamp    time.Time
	RawTimestamp string
}

// DecodeWebhookSecret strictly decodes a Resend/Svix signing secret.
// Secrets prefixed with "whsec_" are strictly base64-decoded with no fallback;
// other non-empty secrets are used as raw UTF-8 bytes.
func DecodeWebhookSecret(secret string) ([]byte, error) {
	trimmed := strings.TrimSpace(secret)
	if trimmed == "" {
		return nil, ErrWebhookUnconfigured
	}
	var key []byte
	if strings.HasPrefix(trimmed, "whsec_") {
		encoded := strings.TrimSpace(strings.TrimPrefix(trimmed, "whsec_"))
		if encoded == "" {
			return nil, ErrWebhookUnconfigured
		}
		decoded, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return nil, ErrWebhookUnconfigured
		}
		key = decoded
	} else {
		key = []byte(trimmed)
	}
	if len(key) == 0 {
		return nil, ErrWebhookUnconfigured
	}
	return key, nil
}

// SignWebhook computes a Standard Webhooks / Svix `v1,<base64-hmac-sha256>`
// signature header for msgID, timestamp, and rawBody.
func SignWebhook(secret, msgID string, timestamp time.Time, rawBody []byte) (string, error) {
	key, err := DecodeWebhookSecret(secret)
	if err != nil {
		return "", err
	}
	return signRawTimestamp(key, msgID, strconv.FormatInt(timestamp.Unix(), 10), rawBody), nil
}

func signRawTimestamp(key []byte, msgID, rawTimestamp string, rawBody []byte) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(msgID))
	_, _ = mac.Write([]byte("."))
	_, _ = mac.Write([]byte(rawTimestamp))
	_, _ = mac.Write([]byte("."))
	_, _ = mac.Write(rawBody)
	return "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// VerifyWebhook verifies Standard Webhooks / Svix HMAC-SHA256 signatures on
// headers and rawBody against secret and now.
//
// Supports BOTH coherent triples:
//   - `svix-id`, `svix-timestamp`, `svix-signature`
//   - `webhook-id`, `webhook-timestamp`, `webhook-signature`
//
// Mixed `svix-*` and `webhook-*` headers are rejected with ErrWebhookMissingHeaders.
// Accepts multiple space-separated `v1,<base64>` signatures using constant-time
// comparison and enforces a replay tolerance window (default 300s, valid 1s..=3600s).
func VerifyWebhook(headers http.Header, rawBody []byte, secret string, now time.Time, tolerance ...time.Duration) (VerifiedWebhook, error) {
	tol := DefaultWebhookTolerance
	if len(tolerance) > 0 {
		tol = tolerance[0]
	}
	if tol < MinWebhookTolerance || tol > MaxWebhookTolerance {
		return VerifiedWebhook{}, ErrWebhookUnconfigured
	}

	msgID, tsHeader, sigHeader, err := extractWebhookHeaders(headers)
	if err != nil {
		return VerifiedWebhook{}, err
	}

	tsRaw := strings.TrimSpace(tsHeader)
	tsUnix, err := strconv.ParseInt(tsRaw, 10, 64)
	if err != nil {
		return VerifiedWebhook{}, ErrWebhookInvalidTimestamp
	}

	tolSecs := uint64(tol / time.Second)
	if absDiffInt64(now.Unix(), tsUnix) > tolSecs {
		return VerifiedWebhook{}, ErrWebhookInvalidTimestamp
	}

	key, err := DecodeWebhookSecret(secret)
	if err != nil {
		return VerifiedWebhook{}, err
	}

	expected := signRawTimestamp(key, msgID, tsRaw, rawBody)
	expectedSig := []byte(strings.TrimPrefix(expected, "v1,"))

	matched := false
	for _, token := range strings.Fields(sigHeader) {
		cand, ok := strings.CutPrefix(token, "v1,")
		if !ok {
			continue
		}
		candBytes := []byte(cand)
		if len(candBytes) == len(expectedSig) && subtle.ConstantTimeCompare(candBytes, expectedSig) == 1 {
			matched = true
			break
		}
	}
	if !matched {
		return VerifiedWebhook{}, ErrWebhookInvalidSignature
	}

	return VerifiedWebhook{
		ID:           msgID,
		Timestamp:    time.Unix(tsUnix, 0).UTC(),
		RawTimestamp: tsRaw,
	}, nil
}

func extractWebhookHeaders(headers http.Header) (id, ts, sig string, err error) {
	if headers == nil {
		return "", "", "", ErrWebhookMissingHeaders
	}
	hasSvix := headers.Get("svix-id") != "" || headers.Get("svix-timestamp") != "" || headers.Get("svix-signature") != ""
	if hasSvix {
		id = strings.TrimSpace(headers.Get("svix-id"))
		ts = strings.TrimSpace(headers.Get("svix-timestamp"))
		sig = strings.TrimSpace(headers.Get("svix-signature"))
	} else {
		id = strings.TrimSpace(headers.Get("webhook-id"))
		ts = strings.TrimSpace(headers.Get("webhook-timestamp"))
		sig = strings.TrimSpace(headers.Get("webhook-signature"))
	}
	if id == "" || ts == "" || sig == "" {
		return "", "", "", ErrWebhookMissingHeaders
	}
	return id, ts, sig, nil
}

func absDiffInt64(a, b int64) uint64 {
	if a >= b {
		return uint64(a) - uint64(b)
	}
	return uint64(b) - uint64(a)
}

// ParseWebhookEvent decodes a verified Resend webhook JSON payload into both
// a catch-all WebhookReceivedEvent and a strongly typed concrete event.
func ParseWebhookEvent(webhookID string, timestamp time.Time, rawBody []byte) (*ParsedWebhookEvent, error) {
	var envelope struct {
		Type string          `json:"type"`
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(rawBody, &envelope); err != nil {
		return nil, ErrWebhookInvalidPayload
	}
	if strings.TrimSpace(envelope.Type) == "" || len(bytes.TrimSpace(envelope.Data)) == 0 {
		return nil, ErrWebhookInvalidPayload
	}

	var dataMap map[string]any
	if err := json.Unmarshal(envelope.Data, &dataMap); err != nil || dataMap == nil {
		return nil, ErrWebhookInvalidPayload
	}

	ts := timestamp.Unix()
	rawCopy := bytes.Clone(envelope.Data)
	parsed := &ParsedWebhookEvent{
		WebhookID: webhookID,
		Timestamp: timestamp,
		Type:      envelope.Type,
		Received: WebhookReceivedEvent{
			WebhookID:        webhookID,
			WebhookTimestamp: ts,
			EventType:        envelope.Type,
			Data:             dataMap,
			Raw:              bytes.Clone(rawCopy),
		},
	}

	switch envelope.Type {
	case EventTypeEmailSent:
		emailID, ok := reqStr(dataMap, "email_id")
		if !ok {
			return nil, ErrWebhookInvalidEventData
		}
		parsed.Typed = EmailSentEvent{
			WebhookID:        webhookID,
			WebhookTimestamp: ts,
			EmailID:          emailID,
			From:             optStr(dataMap, "from"),
			To:               optStrList(dataMap, "to"),
			Subject:          optStr(dataMap, "subject"),
			Raw:              bytes.Clone(rawCopy),
		}
	case EventTypeEmailDelivered:
		emailID, ok := reqStr(dataMap, "email_id")
		if !ok {
			return nil, ErrWebhookInvalidEventData
		}
		parsed.Typed = EmailDeliveredEvent{
			WebhookID:        webhookID,
			WebhookTimestamp: ts,
			EmailID:          emailID,
			From:             optStr(dataMap, "from"),
			To:               optStrList(dataMap, "to"),
			Subject:          optStr(dataMap, "subject"),
			Raw:              bytes.Clone(rawCopy),
		}
	case EventTypeEmailDeliveryDelayed:
		emailID, ok := reqStr(dataMap, "email_id")
		if !ok {
			return nil, ErrWebhookInvalidEventData
		}
		parsed.Typed = EmailDeliveryDelayedEvent{
			WebhookID:        webhookID,
			WebhookTimestamp: ts,
			EmailID:          emailID,
			To:               optStrList(dataMap, "to"),
			Raw:              bytes.Clone(rawCopy),
		}
	case EventTypeEmailBounced:
		emailID, ok := reqStr(dataMap, "email_id")
		if !ok {
			return nil, ErrWebhookInvalidEventData
		}
		bounce, _ := dataMap["bounce"].(map[string]any)
		parsed.Typed = EmailBouncedEvent{
			WebhookID:        webhookID,
			WebhookTimestamp: ts,
			EmailID:          emailID,
			To:               optStrList(dataMap, "to"),
			BounceType:       optStr(bounce, "type"),
			BounceSubType:    optStr(bounce, "subType"),
			BounceMessage:    optStr(bounce, "message"),
			Raw:              bytes.Clone(rawCopy),
		}
	case EventTypeEmailComplained:
		emailID, ok := reqStr(dataMap, "email_id")
		if !ok {
			return nil, ErrWebhookInvalidEventData
		}
		parsed.Typed = EmailComplainedEvent{
			WebhookID:        webhookID,
			WebhookTimestamp: ts,
			EmailID:          emailID,
			To:               optStrList(dataMap, "to"),
			Raw:              bytes.Clone(rawCopy),
		}
	case EventTypeEmailOpened:
		emailID, ok := reqStr(dataMap, "email_id")
		if !ok {
			return nil, ErrWebhookInvalidEventData
		}
		parsed.Typed = EmailOpenedEvent{
			WebhookID:        webhookID,
			WebhookTimestamp: ts,
			EmailID:          emailID,
			To:               optStrList(dataMap, "to"),
			Raw:              bytes.Clone(rawCopy),
		}
	case EventTypeEmailClicked:
		emailID, ok := reqStr(dataMap, "email_id")
		if !ok {
			return nil, ErrWebhookInvalidEventData
		}
		click, _ := dataMap["click"].(map[string]any)
		parsed.Typed = EmailClickedEvent{
			WebhookID:        webhookID,
			WebhookTimestamp: ts,
			EmailID:          emailID,
			To:               optStrList(dataMap, "to"),
			ClickLink:        optStr(click, "link"),
			IPAddress:        optStr(click, "ipAddress"),
			UserAgent:        optStr(click, "userAgent"),
			Raw:              bytes.Clone(rawCopy),
		}
	}

	return parsed, nil
}

func optStr(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, ok := m[key].(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(v)
}

func reqStr(m map[string]any, key string) (string, bool) {
	v := optStr(m, key)
	return v, v != ""
}

func optStrList(m map[string]any, key string) []string {
	if m == nil {
		return nil
	}
	switch v := m[key].(type) {
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok {
				if trimmed := strings.TrimSpace(s); trimmed != "" {
					out = append(out, trimmed)
				}
			}
		}
		return out
	case string:
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return []string{trimmed}
		}
	}
	return nil
}

// WebhookHandler returns a go.laravel.com/web.Handler that verifies Resend
// Standard Webhooks / Svix signatures, deduplicates deliveries via Laravel's
// cache, dispatches WebhookReceivedEvent + the typed event via event.Dispatch,
// and optionally invokes onEvent.
func WebhookHandler(cfg Config, onEvent func(ctx context.Context, ev *ParsedWebhookEvent) error) web.Handler {
	return func(r *web.Request) *web.Response {
		if !cfg.WebhooksEnabled {
			return web.Fail(ErrWebhookDisabled)
		}
		tol, err := cfg.ValidatedTolerance()
		if err != nil {
			return web.Fail(ErrWebhookUnconfigured)
		}
		secret := strings.TrimSpace(cfg.WebhookSecret)
		if secret == "" {
			return web.Fail(ErrWebhookUnconfigured)
		}

		if r.Body == nil || r.Body == http.NoBody {
			return web.Fail(ErrWebhookInvalidPayload)
		}
		rawBody, err := io.ReadAll(io.LimitReader(r.Body, maxWebhookBody+1))
		if err != nil {
			if web.StatusOf(err) == http.StatusRequestEntityTooLarge {
				return web.Fail(ErrWebhookPayloadTooLarge)
			}
			return web.Fail(ErrWebhookInvalidPayload)
		}
		if len(rawBody) > maxWebhookBody {
			return web.Fail(ErrWebhookPayloadTooLarge)
		}
		r.Body = io.NopCloser(bytes.NewReader(rawBody))

		now := safeNow(r)
		verified, err := VerifyWebhook(r.Header, rawBody, secret, now, tol)
		if err != nil {
			return web.Fail(err)
		}

		// Validate known event payloads BEFORE claiming dedup key or dispatching listeners.
		parsed, err := ParseWebhookEvent(verified.ID, verified.Timestamp, rawBody)
		if err != nil {
			return web.Fail(err)
		}

		dedupTTL := cfg.EffectiveDedupTTL()
		doneKey := "resend:webhook:" + verified.ID
		if done, ok, err := cache.Get[bool](r, doneKey); err != nil {
			return web.Fail(err)
		} else if ok && done {
			return web.JSON(map[string]any{
				"received":  true,
				"duplicate": true,
			})
		}

		lockTTL := cfg.EffectiveWebhookLockTTL()
		lockKey := "resend:webhook:lock:" + verified.ID
		lock := cache.Lock(lockKey, lockTTL)
		acquired, err := lock.Acquire(r)
		if err != nil {
			return web.Fail(err)
		}
		if !acquired {
			// Re-check completion marker in case the in-flight worker just finished.
			if done, ok, err := cache.Get[bool](r, doneKey); err == nil && ok && done {
				return web.JSON(map[string]any{
					"received":  true,
					"duplicate": true,
				})
			}
			return web.Fail(ErrWebhookInProgress)
		}

		workCtx, cancelWork := context.WithCancel(r)
		var leaseLost atomic.Bool
		stopRenew := make(chan struct{})
		renewDone := make(chan struct{})
		renewInterval := max(lockTTL/3, 10*time.Millisecond)
		go func() {
			defer close(renewDone)
			ticker := time.NewTicker(renewInterval)
			defer ticker.Stop()
			for {
				select {
				case <-stopRenew:
					return
				case <-ticker.C:
					renewCtx, cancelRenew := context.WithTimeout(context.WithoutCancel(r), max(lockTTL/2, 50*time.Millisecond))
					refreshed, refreshErr := lock.Refresh(renewCtx)
					cancelRenew()
					if refreshErr == nil && !refreshed {
						leaseLost.Store(true)
						cancelWork()
						return
					}
				}
			}
		}()
		defer func() {
			close(stopRenew)
			<-renewDone
			cancelWork()
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(r), 5*time.Second)
			defer cancel()
			_, _ = lock.Release(cleanupCtx)
		}()

		// Double-check completion marker after acquiring the lock.
		if done, ok, err := cache.Get[bool](r, doneKey); err != nil {
			return web.Fail(err)
		} else if ok && done {
			return web.JSON(map[string]any{
				"received":  true,
				"duplicate": true,
			})
		}

		runStage := func(stage string, fn func() error) error {
			if leaseLost.Load() {
				return ErrWebhookInProgress
			}
			stageKey := doneKey + ":stage:" + stage
			if completed, ok, err := cache.Get[bool](r, stageKey); err != nil {
				return err
			} else if ok && completed {
				return nil
			}
			if err := fn(); err != nil {
				return err
			}
			if leaseLost.Load() {
				return ErrWebhookInProgress
			}
			saveCtx, cancelSave := context.WithTimeout(context.WithoutCancel(r), 5*time.Second)
			defer cancelSave()
			return cache.Put(saveCtx, stageKey, true, dedupTTL)
		}

		dispatchErr := func() error {
			if err := runStage("received", func() error {
				receivedEv := parsed.Received
				receivedEv.Raw = bytes.Clone(parsed.Received.Raw)
				return event.Dispatch(workCtx, receivedEv)
			}); err != nil {
				return err
			}
			if parsed.Typed != nil {
				if err := runStage("typed", func() error {
					return event.Dispatch(workCtx, parsed.Typed)
				}); err != nil {
					return err
				}
			}
			if onEvent != nil {
				if err := runStage("callback", func() error {
					return onEvent(workCtx, parsed)
				}); err != nil {
					return err
				}
			}
			return nil
		}()

		if dispatchErr != nil {
			return web.Fail(dispatchErr)
		}
		if leaseLost.Load() {
			return web.Fail(ErrWebhookInProgress)
		}

		saveCtx, cancelSave := context.WithTimeout(context.WithoutCancel(r), 5*time.Second)
		defer cancelSave()
		if err := cache.Put(saveCtx, doneKey, true, dedupTTL); err != nil {
			return web.Fail(err)
		}

		return web.JSON(map[string]any{"received": true})
	}
}

func safeNow(ctx context.Context) (now time.Time) {
	defer func() {
		if recover() != nil {
			now = time.Now().UTC()
		}
	}()
	return date.Now(ctx)
}
