package resend_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/mail"

	"github.com/kitze/laravel-go-mail-kit"
	"github.com/kitze/laravel-go-resend"
)

func sampleSecret() string {
	return "whsec_" + base64.StdEncoding.EncodeToString([]byte("super_secret_resend_key_32bytes!"))
}

func TestConfigRedactionAndWebhookCrypto(t *testing.T) {
	t.Parallel()

	cfg := resend.DefaultConfig("re_live_secret_value")
	cfg.WebhookSecret = sampleSecret()
	dbg := cfg.String()
	if strings.Contains(dbg, "re_live_secret_value") || strings.Contains(dbg, "whsec_") || !strings.Contains(dbg, "[REDACTED]") {
		t.Fatalf("secret leaked in Config.String(): %s", dbg)
	}

	cfg.APIBaseURL = "http://not-loopback.example.com"
	if _, err := cfg.ValidateAPIBaseURL(); err == nil {
		t.Fatal("expected error for non-loopback http URL")
	}

	if _, err := resend.DecodeWebhookSecret("whsec_!!!invalid!!!"); !errors.Is(err, resend.ErrWebhookUnconfigured) {
		t.Fatalf("expected ErrWebhookUnconfigured for bad base64, got %v", err)
	}
	if _, err := resend.DecodeWebhookSecret(""); !errors.Is(err, resend.ErrWebhookUnconfigured) {
		t.Fatalf("expected ErrWebhookUnconfigured for empty secret, got %v", err)
	}

	// Independent golden vector computed directly via raw HMAC-SHA256.
	rawKey := []byte("super_secret_resend_key_32bytes!")
	secret := sampleSecret()
	id := "msg_svix_golden_1"
	ts := int64(1700000000)
	tsStr := strconv.FormatInt(ts, 10)
	body := []byte(`{"type":"email.delivered","data":{"email_id":"em_1"}}`)

	mac := hmac.New(sha256.New, rawKey)
	mac.Write([]byte(id + "." + tsStr + "."))
	mac.Write(body)
	sig := "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))

	// 1. Valid Svix headers.
	svixHeaders := http.Header{
		"Svix-Id":        {id},
		"Svix-Timestamp": {tsStr},
		"Svix-Signature": {sig},
	}
	verified, err := resend.VerifyWebhook(svixHeaders, body, secret, time.Unix(ts+50, 0), 300*time.Second)
	if err != nil || verified.ID != id || verified.Timestamp.Unix() != ts {
		t.Fatalf("expected valid svix verify, got (%+v, %v)", verified, err)
	}

	// 2. Valid Standard Webhooks (webhook-*) headers + multiple space-separated signatures (rotation).
	stdHeaders := http.Header{
		"Webhook-Id":        {id},
		"Webhook-Timestamp": {tsStr},
		"Webhook-Signature": {"v1,ZmFrZV9vbGRfc2ln " + sig + " v2,ignored"},
	}
	verified, err = resend.VerifyWebhook(stdHeaders, body, secret, time.Unix(ts-50, 0), 300*time.Second)
	if err != nil || verified.ID != id {
		t.Fatalf("expected valid standard-webhook verify with rotation, got (%+v, %v)", verified, err)
	}

	// 3. Replay outside tolerance (past & future & MinInt64).
	if _, err := resend.VerifyWebhook(svixHeaders, body, secret, time.Unix(ts+1000, 0), 300*time.Second); !errors.Is(err, resend.ErrWebhookInvalidTimestamp) {
		t.Fatalf("expected ErrWebhookInvalidTimestamp for expired replay, got %v", err)
	}
	if _, err := resend.VerifyWebhook(svixHeaders, body, secret, time.Unix(ts-1000, 0), 300*time.Second); !errors.Is(err, resend.ErrWebhookInvalidTimestamp) {
		t.Fatalf("expected ErrWebhookInvalidTimestamp for far-future timestamp, got %v", err)
	}
	minHeaders := http.Header{
		"Svix-Id":        {id},
		"Svix-Timestamp": {strconv.FormatInt(math.MinInt64, 10)},
		"Svix-Signature": {sig},
	}
	if _, err := resend.VerifyWebhook(minHeaders, body, secret, time.Unix(ts, 0), 300*time.Second); !errors.Is(err, resend.ErrWebhookInvalidTimestamp) {
		t.Fatalf("expected ErrWebhookInvalidTimestamp for MinInt64, got %v", err)
	}

	// 4. Tampered body fails signature check.
	tampered := []byte(`{"type":"email.delivered","data":{"email_id":"em_2"}}`)
	if _, err := resend.VerifyWebhook(svixHeaders, tampered, secret, time.Unix(ts+10, 0), 300*time.Second); !errors.Is(err, resend.ErrWebhookInvalidSignature) {
		t.Fatalf("expected ErrWebhookInvalidSignature for tampered body, got %v", err)
	}

	// 5. Mixed svix-* and webhook-* headers rejected.
	mixed := http.Header{
		"Svix-Id":           {id},
		"Webhook-Timestamp": {tsStr},
		"Svix-Signature":    {sig},
	}
	if _, err := resend.VerifyWebhook(mixed, body, secret, time.Unix(ts, 0), 300*time.Second); !errors.Is(err, resend.ErrWebhookMissingHeaders) {
		t.Fatalf("expected ErrWebhookMissingHeaders for mixed headers, got %v", err)
	}
}

func TestLaravelWebhookDisabledAndVerifiedDispatchWithDedup(t *testing.T) {
	t.Parallel()

	secret := sampleSecret()

	// 1. Fail-closed 404 when RESEND_WEBHOOKS_ENABLED=false.
	disabledEnv := config.NewEnv(map[string]string{
		"APP_ENV":                 string(config.Testing),
		"APP_KEY":                 "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"APP_URL":                 "http://localhost",
		"CACHE_STORE":             "memory",
		"SESSION_DRIVER":          "memory",
		"RESEND_API_KEY":          "re_test_123",
		"RESEND_WEBHOOKS_ENABLED": "false",
		"RESEND_WEBHOOK_SECRET":   secret,
	})
	disabledApp, err := laravel.New(laravel.Options{
		Config:   config.FromEnv(disabledEnv),
		Env:      disabledEnv,
		Packages: []laravel.Package{resend.New()},
	})
	if err != nil {
		t.Fatalf("laravel.New disabled: %v", err)
	}
	t.Cleanup(func() { _ = disabledApp.Close() })

	req := httptest.NewRequest(http.MethodPost, "http://localhost/webhooks/resend", strings.NewReader("{}"))
	rec := httptest.NewRecorder()
	disabledApp.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("disabled webhook status = %d, want 404", rec.Code)
	}

	// 2. Enabled webhook verifies, dispatches typed events, deduplicates, and releases dedup on error.
	var mu sync.Mutex
	var bounced []resend.EmailBouncedEvent
	var clicked []resend.EmailClickedEvent
	var received []resend.WebhookReceivedEvent
	failNext := false

	enabledEnv := config.NewEnv(map[string]string{
		"APP_ENV":                 string(config.Testing),
		"APP_KEY":                 "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"APP_URL":                 "http://localhost",
		"CACHE_STORE":             "memory",
		"SESSION_DRIVER":          "memory",
		"RESEND_API_KEY":          "re_test_123",
		"RESEND_WEBHOOKS_ENABLED": "true",
		"RESEND_WEBHOOK_SECRET":   secret,
	})
	app, err := laravel.New(laravel.Options{
		Config:   config.FromEnv(enabledEnv),
		Env:      enabledEnv,
		Packages: []laravel.Package{resend.New()},
		Listeners: []laravel.Listener{
			laravel.Listen(func(_ context.Context, e resend.WebhookReceivedEvent) error {
				mu.Lock()
				defer mu.Unlock()
				if failNext {
					failNext = false
					return errors.New("transient downstream error")
				}
				received = append(received, e)
				return nil
			}),
			laravel.Listen(func(_ context.Context, e resend.EmailBouncedEvent) error {
				mu.Lock()
				defer mu.Unlock()
				bounced = append(bounced, e)
				return nil
			}),
			laravel.Listen(func(_ context.Context, e resend.EmailClickedEvent) error {
				mu.Lock()
				defer mu.Unlock()
				clicked = append(clicked, e)
				return nil
			}),
		},
	})
	if err != nil {
		t.Fatalf("laravel.New enabled: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })

	postWebhook := func(id string, useStandardHeaders bool, payload []byte) *httptest.ResponseRecorder {
		now := time.Now().UTC()
		sig, err := resend.SignWebhook(secret, id, now, payload)
		if err != nil {
			t.Fatalf("SignWebhook: %v", err)
		}
		r := httptest.NewRequest(http.MethodPost, "http://localhost/webhooks/resend", bytes.NewReader(payload))
		r.Header.Set("Content-Type", "application/json")
		if useStandardHeaders {
			r.Header.Set("webhook-id", id)
			r.Header.Set("webhook-timestamp", strconv.FormatInt(now.Unix(), 10))
			r.Header.Set("webhook-signature", sig)
		} else {
			r.Header.Set("svix-id", id)
			r.Header.Set("svix-timestamp", strconv.FormatInt(now.Unix(), 10))
			r.Header.Set("svix-signature", sig)
		}
		w := httptest.NewRecorder()
		app.ServeHTTP(w, r)
		return w
	}

	bounceBody := []byte(`{"type":"email.bounced","data":{"email_id":"em_bounce_1","to":["bounced@example.com"],"bounce":{"type":"Permanent","subType":"General","message":"Mailbox does not exist"}}}`)
	if w := postWebhook("svix_bounce_1", false, bounceBody); w.Code != http.StatusOK {
		t.Fatalf("bounce webhook status = %d, body = %s", w.Code, w.Body.String())
	}
	// Duplicate delivery is deduplicated cleanly.
	dupW := postWebhook("svix_bounce_1", false, bounceBody)
	if dupW.Code != http.StatusOK || !strings.Contains(dupW.Body.String(), `"duplicate":true`) {
		t.Fatalf("expected duplicate=true, got code=%d body=%s", dupW.Code, dupW.Body.String())
	}

	// Click event via webhook-* headers.
	clickBody := []byte(`{"type":"email.clicked","data":{"email_id":"em_click_1","to":["alice@example.com"],"click":{"link":"https://example.com","ipAddress":"1.2.3.4","userAgent":"Mozilla/5.0"}}}`)
	if w := postWebhook("wh_click_1", true, clickBody); w.Code != http.StatusOK {
		t.Fatalf("click webhook status = %d, body = %s", w.Code, w.Body.String())
	}

	// Malformed email.delivered missing email_id returns 422 before dispatching.
	badBody := []byte(`{"type":"email.delivered","data":{}}`)
	if w := postWebhook("svix_bad_1", false, badBody); w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("malformed payload status = %d, want 422", w.Code)
	}

	// Failed listener releases dedup claim so retry succeeds.
	mu.Lock()
	failNext = true
	mu.Unlock()
	sentBody := []byte(`{"type":"email.sent","data":{"email_id":"em_retry_1","to":["u@example.com"]}}`)
	if w := postWebhook("svix_retry_1", false, sentBody); w.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on listener failure, got %d", w.Code)
	}
	if w := postWebhook("svix_retry_1", false, sentBody); w.Code != http.StatusOK || strings.Contains(w.Body.String(), `"duplicate":true`) {
		t.Fatalf("expected retry to succeed without duplicate, got code=%d body=%s", w.Code, w.Body.String())
	}

	mu.Lock()
	defer mu.Unlock()
	if len(bounced) != 1 || bounced[0].EmailID != "em_bounce_1" || bounced[0].BounceType != "Permanent" {
		t.Fatalf("unexpected bounced events: %+v", bounced)
	}
	if len(clicked) != 1 || clicked[0].ClickLink != "https://example.com" || clicked[0].IPAddress != "1.2.3.4" {
		t.Fatalf("unexpected clicked events: %+v", clicked)
	}
	if len(received) != 3 {
		t.Fatalf("expected 3 received events, got %d", len(received))
	}
}

func TestClientRESTMethodsAndLaravelTransport(t *testing.T) {
	t.Parallel()

	var lastReq struct {
		mu     sync.Mutex
		method string
		path   string
		auth   string
		idem   string
		body   []byte
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(r.Body)

		lastReq.mu.Lock()
		lastReq.method = r.Method
		lastReq.path = r.URL.Path
		lastReq.auth = r.Header.Get("Authorization")
		lastReq.idem = r.Header.Get("Idempotency-Key")
		lastReq.body = buf.Bytes()
		lastReq.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/emails":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "em_sched_1"})
		case r.Method == http.MethodPost && r.URL.Path == "/emails/batch":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{{"id": "em_b1"}, {"id": "em_b2"}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/emails/em_sched_1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":         "em_sched_1",
				"from":       "hello@example.com",
				"to":         []string{"alice@example.com"},
				"subject":    "Scheduled",
				"last_event": "scheduled",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/emails/em_sched_1/cancel":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "em_sched_1"})
		case r.Method == http.MethodPost && r.URL.Path == "/audiences/aud_1/contacts":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":           "cnt_1",
				"email":        "alice@example.com",
				"unsubscribed": false,
			})
		case r.Method == http.MethodDelete && r.URL.Path == "/audiences/aud_1/contacts/cnt_1":
			_ = json.NewEncoder(w).Encode(map[string]any{"deleted": true})
		default:
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name":    "validation_error",
				"message": "unexpected route",
			})
		}
	}))
	t.Cleanup(srv.Close)

	env := config.NewEnv(map[string]string{
		"APP_ENV":                       string(config.Testing),
		"APP_KEY":                       "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"CACHE_STORE":                   "memory",
		"SESSION_DRIVER":                "memory",
		"MAIL_MAILER":                   "resend",
		"MAIL_FROM_ADDRESS":             "hello@example.com",
		"MAIL_FROM_NAME":                "Acme",
		"RESEND_API_KEY":                "re_test_123456",
		"RESEND_API_BASE_URL":           srv.URL,
		"RESEND_ALLOW_INSECURE_API_URL": "true",
	})
	app, err := laravel.New(laravel.Options{
		Config:   config.FromEnv(env),
		Env:      env,
		Packages: []laravel.Package{resend.New()},
	})
	if err != nil {
		t.Fatalf("laravel.New failed: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })

	ctx := app.Context(context.Background())

	// 1. Laravel mail.Transport send with tags, cc, bcc, reply_to, attachments, and topic.
	err = mail.To(mail.Addr("alice@example.com")).
		CC(mail.Addr("cc@example.com")).
		BCC(mail.Addr("bcc@example.com")).
		Send(ctx, mail.Message{
			Subject:     "Hello Resend",
			HTML:        "<p>Hi</p>",
			ReplyTo:     []mail.Address{mail.Addr("support@example.com")},
			Tags:        map[string]string{"env": "test"},
			Attachments: []mail.Attachment{mail.AttachData([]byte("hello"), "note.txt")},
			Options:     []mail.TransportOption{resend.Topic{ID: "updates"}},
		})
	if err != nil {
		t.Fatalf("mail.Send via resend failed: %v", err)
	}

	lastReq.mu.Lock()
	var sentBody map[string]any
	_ = json.Unmarshal(lastReq.body, &sentBody)
	auth, idem := lastReq.auth, lastReq.idem
	lastReq.mu.Unlock()

	if auth != "Bearer re_test_123456" || idem == "" {
		t.Fatalf("unexpected auth=%q idem=%q", auth, idem)
	}
	if sentBody["topic_id"] != "updates" {
		t.Fatalf("expected topic_id=updates, got %#v", sentBody["topic_id"])
	}

	// 2. Direct mailkit.Mailer interface via resend.From(ctx).
	client := resend.From(ctx)
	mRes, err := client.Send(ctx, mailkit.Message{
		From:           mailkit.Addr("hello@example.com", "Acme"),
		To:             []mailkit.Address{mailkit.Addr("alice@example.com")},
		Subject:        "Via Mailkit",
		HTML:           "<p>Body</p>",
		Tags:           map[string]string{"category": "digest"},
		IdempotencyKey: "idem_mk_1",
	})
	if err != nil || mRes.ID != "em_sched_1" || mRes.Provider != "resend" {
		t.Fatalf("client.Send failed: %+v, err=%v", mRes, err)
	}

	// 3. Batch, GetEmail, CancelEmail, UpsertContact, RemoveContact, and traversal guard.
	batch, err := client.SendBatch(ctx, []resend.SendEmailRequest{
		{From: "hello@example.com", To: []string{"a@example.com"}, Subject: "One", Text: "1"},
		{From: "hello@example.com", To: []string{"b@example.com"}, Subject: "Two", Text: "2"},
	}, "idem_batch_1")
	if err != nil || len(batch.Data) != 2 {
		t.Fatalf("SendBatch failed: %+v, err=%v", batch, err)
	}

	detail, err := client.GetEmail(ctx, "em_sched_1")
	if err != nil || detail.LastEvent != "scheduled" {
		t.Fatalf("GetEmail failed: %+v, err=%v", detail, err)
	}

	canceled, err := client.CancelEmail(ctx, "em_sched_1")
	if err != nil || canceled.ID != "em_sched_1" {
		t.Fatalf("CancelEmail failed: %+v, err=%v", canceled, err)
	}

	unsub := false
	contact, err := client.UpsertContact(ctx, "aud_1", resend.UpsertContactRequest{
		Email:        "alice@example.com",
		FirstName:    "Alice",
		Unsubscribed: &unsub,
	})
	if err != nil || contact.ID != "cnt_1" {
		t.Fatalf("UpsertContact failed: %+v, err=%v", contact, err)
	}

	if err := client.RemoveContact(ctx, "aud_1", "cnt_1"); err != nil {
		t.Fatalf("RemoveContact failed: %v", err)
	}

	if _, err := client.GetEmail(ctx, "../secret"); !errors.Is(err, resend.ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest for path traversal, got %v", err)
	}
}

func TestWebhookInFlight503CanceledCleanupDedupFloorAndLateOnWebhookEvent(t *testing.T) {
	t.Parallel()

	// 1. Dedup TTL floor must cover at least 2*tolerance+1s.
	cfg := resend.DefaultConfig("re_test")
	cfg.WebhookTolerance = 300 * time.Second
	cfg.WebhookDedupTTL = 5 * time.Second
	if got := cfg.EffectiveDedupTTL(); got < 601*time.Second {
		t.Fatalf("EffectiveDedupTTL() = %s, want >= 601s", got)
	}

	secret := sampleSecret()
	started := make(chan struct{})
	release := make(chan struct{})
	var callbackHits atomic.Int32
	var cancelFirst atomic.Bool
	cancelFirst.Store(true)

	pkg := resend.New()
	env := config.NewEnv(map[string]string{
		"APP_ENV":                 string(config.Testing),
		"APP_KEY":                 "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"APP_URL":                 "http://localhost",
		"CACHE_STORE":             "memory",
		"SESSION_DRIVER":          "memory",
		"RESEND_API_KEY":          "re_test_123",
		"RESEND_WEBHOOKS_ENABLED": "true",
		"RESEND_WEBHOOK_SECRET":   secret,
	})
	app, err := laravel.New(laravel.Options{
		Config:   config.FromEnv(env),
		Env:      env,
		Packages: []laravel.Package{pkg},
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })

	// Register OnWebhookEvent AFTER Register/laravel.New to verify late registration works.
	pkg.OnWebhookEvent(func(ctx context.Context, ev *resend.ParsedWebhookEvent) error {
		if ev.WebhookID == "wh_inflight_1" && cancelFirst.CompareAndSwap(true, false) {
			close(started)
			<-release
			// go.laravel.com v0.4.0 propagates HTTP/1 request cancellation asynchronously via context.AfterFunc.
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Second):
				return errors.New("request context cancellation did not propagate")
			}
		}
		callbackHits.Add(1)
		return nil
	})

	makeReq := func(ctx context.Context, id string, payload []byte) *http.Request {
		now := time.Now().UTC()
		sig, err := resend.SignWebhook(secret, id, now, payload)
		if err != nil {
			t.Fatalf("SignWebhook: %v", err)
		}
		r := httptest.NewRequest(http.MethodPost, "http://localhost/webhooks/resend", bytes.NewReader(payload)).WithContext(ctx)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("svix-id", id)
		r.Header.Set("svix-timestamp", strconv.FormatInt(now.Unix(), 10))
		r.Header.Set("svix-signature", sig)
		return r
	}

	payload := []byte(`{"type":"email.delivered","data":{"email_id":"em_if_1","to":["a@example.com"]}}`)

	// Start request A with a cancelable context (construct request on test goroutine).
	ctxA, cancelA := context.WithCancel(context.Background())
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	defer cancelA()

	reqA := makeReq(ctxA, "wh_inflight_1", payload)
	recA := httptest.NewRecorder()
	doneA := make(chan struct{})
	go func() {
		defer close(doneA)
		app.ServeHTTP(recA, reqA)
	}()

	select {
	case <-started:
	case <-doneA:
		t.Fatalf("request A returned before callback: status=%d body=%s", recA.Code, recA.Body.String())
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for callback to start")
	}

	// Concurrent delivery B while A is in-flight must get retryable 503 (NOT 200 duplicate).
	recB := httptest.NewRecorder()
	app.ServeHTTP(recB, makeReq(context.Background(), "wh_inflight_1", payload))
	if recB.Code != http.StatusServiceUnavailable {
		t.Fatalf("concurrent in-flight webhook status = %d, want 503 (body=%s)", recB.Code, recB.Body.String())
	}

	// Cancel request A so its context is canceled during cleanup, then release it.
	cancelA()
	unblock()
	select {
	case <-doneA:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for request A to finish")
	}

	// Subsequent retry C must succeed (200, not duplicate) and invoke late-registered OnWebhookEvent.
	recC := httptest.NewRecorder()
	app.ServeHTTP(recC, makeReq(context.Background(), "wh_inflight_1", payload))
	if recC.Code != http.StatusOK || strings.Contains(recC.Body.String(), `"duplicate":true`) {
		t.Fatalf("retry after canceled in-flight delivery failed: code=%d body=%s", recC.Code, recC.Body.String())
	}
	if callbackHits.Load() != 1 {
		t.Fatalf("expected late OnWebhookEvent callback to run once, got %d", callbackHits.Load())
	}
}

func TestClientMailkitValidationRedirectsAndTimeoutBounds(t *testing.T) {
	t.Parallel()

	var redirectHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirected" {
			redirectHits.Add(1)
			w.WriteHeader(http.StatusOK)
			return
		}
		switch r.Header.Get("Idempotency-Key") {
		case "redir":
			w.Header().Set("Location", "/redirected")
			w.WriteHeader(http.StatusTemporaryRedirect)
			return
		case "stall":
			select {
			case <-r.Context().Done():
			case <-time.After(5 * time.Second):
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "em_ok"})
	}))
	t.Cleanup(srv.Close)

	callerHC := &http.Client{}
	cfg := resend.DefaultConfig("re_test_123")
	cfg.APIBaseURL = srv.URL
	cfg.AllowInsecureAPIURL = true
	cfg.Timeout = time.Second
	cfg.HTTPClient = callerHC
	client := resend.NewClient(cfg)
	if callerHC.CheckRedirect != nil {
		t.Fatal("NewClient must not mutate caller-supplied http.Client")
	}

	// 1. mailkit Client.Send rejects CRLF Subject and non-HTTPS attachment Path.
	if _, err := client.Send(context.Background(), mailkit.Message{
		From:    mailkit.Addr("from@example.com"),
		To:      []mailkit.Address{mailkit.Addr("to@example.com")},
		Subject: "Bad\r\nBcc: evil@attacker.example",
		Text:    "Body",
	}); !errors.Is(err, mailkit.ErrInvalidMessage) {
		t.Fatalf("Client.Send CRLF subject err=%v, want mailkit.ErrInvalidMessage", err)
	}
	if _, err := client.Send(context.Background(), mailkit.Message{
		From:    mailkit.Addr("from@example.com"),
		To:      []mailkit.Address{mailkit.Addr("to@example.com")},
		Subject: "SSRF Path",
		Text:    "Body",
		Attachments: []mailkit.Attachment{
			{Filename: "meta.txt", Path: "http://169.254.169.254/latest/meta-data"},
		},
	}); !errors.Is(err, resend.ErrInvalidRequest) {
		t.Fatalf("Client.Send non-HTTPS attachment path err=%v, want ErrInvalidRequest", err)
	}

	// 2. Custom HTTPClient still refuses 307 redirects.
	if _, err := client.SendEmail(context.Background(), resend.SendEmailRequest{
		From:           "from@example.com",
		To:             []string{"to@example.com"},
		Subject:        "Redir",
		Text:           "Body",
		IdempotencyKey: "redir",
	}); !errors.Is(err, resend.ErrAPI) {
		t.Fatalf("expected ErrAPI on 307 redirect, got %v", err)
	}
	if redirectHits.Load() != 0 {
		t.Fatalf("expected 0 redirect hops, got %d", redirectHits.Load())
	}

	// 3. Configured Timeout caps longer parent deadline on custom HTTPClient.
	longCtx, cancelLong := context.WithTimeout(context.Background(), time.Hour)
	defer cancelLong()
	start := time.Now()
	_, err := client.SendEmail(longCtx, resend.SendEmailRequest{
		From:           "from@example.com",
		To:             []string{"to@example.com"},
		Subject:        "Stall",
		Text:           "Body",
		IdempotencyKey: "stall",
	})
	if !errors.Is(err, resend.ErrHTTP) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected ErrHTTP + DeadlineExceeded, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("request exceeded cfg.Timeout=1s bound: took %s", elapsed)
	}
}
