package resend_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

	mailkit "github.com/kitze/laravel-go-mail-kit"
	"github.com/kitze/laravel-go-resend"
)

func TestMalformed200ResponsesRejected(t *testing.T) {
	t.Parallel()

	badBodies := []struct {
		name string
		body string
	}{
		{"null", "null"},
		{"empty_object", "{}"},
		{"empty_id", `{"id":""}`},
		{"whitespace_id", `{"id":"   "}`},
		{"unrelated_fields", `{"ok":true}`},
	}

	for _, tc := range badBodies {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, tc.body)
			}))
			t.Cleanup(srv.Close)

			cfg := resend.DefaultConfig("re_test_123")
			cfg.APIBaseURL = srv.URL
			cfg.AllowInsecureAPIURL = true
			client := resend.NewClient(cfg)
			ctx := context.Background()

			if _, err := client.SendEmail(ctx, resend.SendEmailRequest{
				From: "from@example.com", To: []string{"to@example.com"}, Subject: "Hi", Text: "Body",
			}); !errors.Is(err, resend.ErrAPI) {
				t.Errorf("SendEmail(%s): err=%v, want ErrAPI", tc.name, err)
			}

			if _, err := client.Send(ctx, mailkit.Message{
				From: mailkit.Addr("from@example.com"), To: []mailkit.Address{mailkit.Addr("to@example.com")}, Subject: "Hi", Text: "Body",
			}); !errors.Is(err, resend.ErrAPI) {
				t.Errorf("Client.Send(%s): err=%v, want ErrAPI", tc.name, err)
			}

			if err := client.Transport().Send(ctx, &mail.Email{
				From: mail.Addr("from@example.com"), To: []mail.Address{mail.Addr("to@example.com")}, Subject: "Hi", Text: "Body",
			}); !errors.Is(err, resend.ErrAPI) {
				t.Errorf("Transport.Send(%s): err=%v, want ErrAPI", tc.name, err)
			}

			if _, err := client.GetEmail(ctx, "em_1"); !errors.Is(err, resend.ErrAPI) {
				t.Errorf("GetEmail(%s): err=%v, want ErrAPI", tc.name, err)
			}

			if _, err := client.CancelEmail(ctx, "em_1"); !errors.Is(err, resend.ErrAPI) {
				t.Errorf("CancelEmail(%s): err=%v, want ErrAPI", tc.name, err)
			}

			if _, err := client.UpsertContact(ctx, "aud_1", resend.UpsertContactRequest{Email: "a@example.com"}); !errors.Is(err, resend.ErrAPI) {
				t.Errorf("UpsertContact(%s): err=%v, want ErrAPI", tc.name, err)
			}
		})
	}
}

func TestSendBatchValidationCardinalityAndIdempotencyKeys(t *testing.T) {
	t.Parallel()

	var (
		mu       sync.Mutex
		respBody string
		gotIdem  string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotIdem = r.Header.Get("Idempotency-Key")
		body := respBody
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)

	cfg := resend.DefaultConfig("re_test_123")
	cfg.APIBaseURL = srv.URL
	cfg.AllowInsecureAPIURL = true
	client := resend.NewClient(cfg)
	ctx := context.Background()

	// 1. Per-message idempotency key must be rejected instead of silently dropped.
	if _, err := client.SendBatch(ctx, []resend.SendEmailRequest{
		{From: "a@example.com", To: []string{"b@example.com"}, Subject: "1", Text: "1", IdempotencyKey: "per-item-key"},
	}, ""); !errors.Is(err, resend.ErrInvalidRequest) {
		t.Fatalf("per-message IdempotencyKey in SendBatch: err=%v, want ErrInvalidRequest", err)
	}

	twoEmails := []resend.SendEmailRequest{
		{From: "a@example.com", To: []string{"b@example.com"}, Subject: "1", Text: "1"},
		{From: "a@example.com", To: []string{"c@example.com"}, Subject: "2", Text: "2"},
	}

	// 2. Malformed batch response cardinalities / missing IDs must fail.
	for _, tc := range []struct {
		name string
		body string
	}{
		{"zero_results", `{"data":[]}`},
		{"one_result", `{"data":[{"id":"em_1"}]}`},
		{"three_results", `{"data":[{"id":"em_1"},{"id":"em_2"},{"id":"em_3"}]}`},
		{"missing_id", `{"data":[{"id":"em_1"},{"id":""}]}`},
	} {
		mu.Lock()
		respBody = tc.body
		mu.Unlock()
		if _, err := client.SendBatch(ctx, twoEmails, "batch-key-1"); !errors.Is(err, resend.ErrAPI) {
			t.Errorf("SendBatch(%s): err=%v, want ErrAPI", tc.name, err)
		}
	}

	// 3. Valid batch response succeeds and sends batch-level Idempotency-Key.
	mu.Lock()
	respBody = `{"data":[{"id":"em_1"},{"id":"em_2"}]}`
	mu.Unlock()
	res, err := client.SendBatch(ctx, twoEmails, "batch-key-ok")
	if err != nil || len(res.Data) != 2 {
		t.Fatalf("valid SendBatch failed: res=%+v err=%v", res, err)
	}
	mu.Lock()
	idem := gotIdem
	mu.Unlock()
	if idem != "batch-key-ok" {
		t.Fatalf("Idempotency-Key = %q, want %q", idem, "batch-key-ok")
	}
}

func TestAPIErrorPermanentClassification(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		err  *resend.APIError
		want bool
	}{
		{"conflict_invalid_idempotent", &resend.APIError{HTTPStatus: http.StatusConflict, Name: "invalid_idempotent_request"}, true},
		{"conflict_concurrent_idempotent", &resend.APIError{HTTPStatus: http.StatusConflict, Name: "concurrent_idempotent_requests"}, false},
		{"validation_422", &resend.APIError{HTTPStatus: http.StatusUnprocessableEntity, Name: "validation_error"}, true},
		{"bad_request_400", &resend.APIError{HTTPStatus: http.StatusBadRequest, Name: "missing_required_field"}, true},
		{"timeout_408", &resend.APIError{HTTPStatus: http.StatusRequestTimeout, Name: "timeout"}, false},
		{"rate_limit_429", &resend.APIError{HTTPStatus: http.StatusTooManyRequests, Name: "rate_limit_exceeded"}, false},
		{"unavailable_503", &resend.APIError{HTTPStatus: http.StatusServiceUnavailable, Name: "service_unavailable"}, false},
	}
	for _, tc := range cases {
		if got := tc.err.Permanent(); got != tc.want {
			t.Errorf("%s: Permanent() = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestTemplateAndAttachmentValidationAndSerialization(t *testing.T) {
	t.Parallel()

	var lastBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastBody, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"em_tmpl_1"}`)
	}))
	t.Cleanup(srv.Close)

	cfg := resend.DefaultConfig("re_test_123")
	cfg.APIBaseURL = srv.URL
	cfg.AllowInsecureAPIURL = true
	client := resend.NewClient(cfg)
	ctx := context.Background()

	// Whitespace-only HTML/Text with Template must be rejected (both single & batch).
	for _, req := range []resend.SendEmailRequest{
		{From: "a@example.com", To: []string{"b@example.com"}, HTML: "   ", Template: &resend.Template{ID: "tpl_1"}},
		{From: "a@example.com", To: []string{"b@example.com"}, Text: "\t\n", Template: &resend.Template{ID: "tpl_1"}},
	} {
		if _, err := client.SendEmail(ctx, req); !errors.Is(err, resend.ErrInvalidRequest) {
			t.Errorf("SendEmail whitespace body + template: err=%v, want ErrInvalidRequest", err)
		}
		if _, err := client.SendBatch(ctx, []resend.SendEmailRequest{req}, ""); !errors.Is(err, resend.ErrInvalidRequest) {
			t.Errorf("SendBatch whitespace body + template: err=%v, want ErrInvalidRequest", err)
		}
	}

	// Ordinary template request succeeds and omits html/text in serialized JSON.
	if _, err := client.SendEmail(ctx, resend.SendEmailRequest{
		From:     "a@example.com",
		To:       []string{"b@example.com"},
		Template: &resend.Template{ID: "tpl_1", Variables: map[string]any{"name": "Alice"}},
	}); err != nil {
		t.Fatalf("valid template SendEmail failed: %v", err)
	}
	var sent map[string]any
	if err := json.Unmarshal(lastBody, &sent); err != nil {
		t.Fatalf("unmarshal sent body: %v", err)
	}
	if _, hasHTML := sent["html"]; hasHTML {
		t.Fatalf("template payload must not contain html: %s", string(lastBody))
	}
	if _, hasText := sent["text"]; hasText {
		t.Fatalf("template payload must not contain text: %s", string(lastBody))
	}

	// Attachment validation: missing source, conflicting source, empty inline attachment.
	if _, err := client.SendEmail(ctx, resend.SendEmailRequest{
		From: "a@example.com", To: []string{"b@example.com"}, Subject: "Hi", Text: "Body",
		Attachments: []resend.Attachment{{Filename: "empty.txt"}},
	}); !errors.Is(err, resend.ErrInvalidRequest) {
		t.Fatalf("attachment missing content/path: err=%v, want ErrInvalidRequest", err)
	}
	if _, err := client.SendEmail(ctx, resend.SendEmailRequest{
		From: "a@example.com", To: []string{"b@example.com"}, Subject: "Hi", Text: "Body",
		Attachments: []resend.Attachment{{Filename: "both.txt", Content: "YQ==", Path: "https://example.com/a.txt"}},
	}); !errors.Is(err, resend.ErrInvalidRequest) {
		t.Fatalf("attachment with both content and path: err=%v, want ErrInvalidRequest", err)
	}
	if _, err := client.Send(ctx, mailkit.Message{
		From: mailkit.Addr("a@example.com"), To: []mailkit.Address{mailkit.Addr("b@example.com")}, Subject: "Hi", Text: "Body",
		Attachments: []mailkit.Attachment{{Filename: "zero.txt", Data: []byte{}}},
	}); !errors.Is(err, resend.ErrInvalidRequest) {
		t.Fatalf("Client.Send empty inline attachment: err=%v, want ErrInvalidRequest", err)
	}
	if err := client.Transport().Send(ctx, &mail.Email{
		From: mail.Addr("a@example.com"), To: []mail.Address{mail.Addr("b@example.com")}, Subject: "Hi", Text: "Body",
		Attachments: []mail.Attachment{mail.AttachData([]byte{}, "zero.txt")},
	}); !errors.Is(err, resend.ErrInvalidRequest) {
		t.Fatalf("Transport.Send empty inline attachment: err=%v, want ErrInvalidRequest", err)
	}
}

func TestValidateAPIBaseURLForceQueryAndPaths(t *testing.T) {
	t.Parallel()

	cases := []struct {
		raw     string
		want    string
		wantErr bool
	}{
		{"https://api.resend.com?", "", true},
		{"https://api.resend.com?foo=bar", "", true},
		{"https://api.resend.com#frag", "", true},
		{"https://api.resend.com/", "https://api.resend.com", false},
		{"https://api.resend.com/proxy/v1/", "https://api.resend.com/proxy/v1", false},
	}
	for _, tc := range cases {
		cfg := resend.DefaultConfig("re_test")
		cfg.APIBaseURL = tc.raw
		got, err := cfg.ValidateAPIBaseURL()
		if tc.wantErr {
			if !errors.Is(err, resend.ErrInvalidConfig) {
				t.Errorf("ValidateAPIBaseURL(%q): err=%v, want ErrInvalidConfig", tc.raw, err)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("ValidateAPIBaseURL(%q) = (%q, %v), want (%q, nil)", tc.raw, got, err, tc.want)
		}
	}
}

func TestParseWebhookEventNullDataAndRawIsolation(t *testing.T) {
	t.Parallel()

	now := time.Now().UTC()

	for _, tc := range []struct {
		name string
		body string
	}{
		{"null_data", `{"type":"custom.unknown","data":null}`},
		{"array_data", `{"type":"custom.unknown","data":[]}`},
		{"missing_data", `{"type":"custom.unknown"}`},
	} {
		if _, err := resend.ParseWebhookEvent("wh_1", now, []byte(tc.body)); !errors.Is(err, resend.ErrWebhookInvalidPayload) {
			t.Errorf("ParseWebhookEvent(%s): err=%v, want ErrWebhookInvalidPayload", tc.name, err)
		}
	}

	// Empty JSON object remains valid for forward-compatible unknown event types.
	evEmpty, err := resend.ParseWebhookEvent("wh_empty", now, []byte(`{"type":"custom.future","data":{}}`))
	if err != nil || evEmpty.Received.Data == nil || evEmpty.Typed != nil {
		t.Fatalf("unknown event with empty object should succeed: ev=%+v err=%v", evEmpty, err)
	}

	// Mutating Received.Raw must NOT mutate Typed's Raw.
	ev, err := resend.ParseWebhookEvent("wh_iso", now, []byte(`{"type":"email.sent","data":{"email_id":"em_iso"}}`))
	if err != nil {
		t.Fatalf("ParseWebhookEvent: %v", err)
	}
	origRaw := string(ev.Received.Raw)
	ev.Received.Raw[0] = 'X'
	sentEv, ok := ev.Typed.(resend.EmailSentEvent)
	if !ok {
		t.Fatalf("expected EmailSentEvent, got %T", ev.Typed)
	}
	if string(sentEv.Raw) != origRaw {
		t.Fatalf("mutating Received.Raw altered Typed.Raw: got %q, want %q", string(sentEv.Raw), origRaw)
	}
}

func TestWebhookLeaseRenewalPartialRetryAndPayloadSizeLimit(t *testing.T) {
	t.Parallel()

	secret := sampleSecret()
	started := make(chan struct{})
	release := make(chan struct{})

	var receivedCount atomic.Int32
	var typedCount atomic.Int32
	var callbackCount atomic.Int32
	var failTypedOnce atomic.Bool
	var failCallbackOnce atomic.Bool
	failTypedOnce.Store(true)
	failCallbackOnce.Store(true)

	var rawFromTyped atomic.Value

	pkg := resend.New(func(cfg *resend.Config) {
		cfg.WebhookLockTTL = 120 * time.Millisecond
	})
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
		Listeners: []laravel.Listener{
			laravel.Listen(func(_ context.Context, e resend.WebhookReceivedEvent) error {
				if e.WebhookID == "wh_partial_1" {
					receivedCount.Add(1)
					// Mutate Received.Raw to verify typed listener still sees untouched bytes.
					if len(e.Raw) > 0 {
						e.Raw[0] = '!'
					}
				}
				return nil
			}),
			laravel.Listen(func(_ context.Context, e resend.EmailDeliveredEvent) error {
				if e.WebhookID == "wh_partial_1" {
					typedCount.Add(1)
					rawFromTyped.Store(string(e.Raw))
					if failTypedOnce.CompareAndSwap(true, false) {
						return errors.New("typed listener failed once")
					}
				}
				return nil
			}),
		},
	})
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })

	pkg.OnWebhookEvent(func(ctx context.Context, ev *resend.ParsedWebhookEvent) error {
		switch ev.WebhookID {
		case "wh_slow_lease":
			close(started)
			select {
			case <-release:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		case "wh_partial_1":
			callbackCount.Add(1)
			if failCallbackOnce.CompareAndSwap(true, false) {
				return errors.New("callback failed once")
			}
		}
		return nil
	})

	makeSignedReq := func(id string, body io.Reader, rawForSig []byte, unknownLength bool) *http.Request {
		now := time.Now().UTC()
		sig, err := resend.SignWebhook(secret, id, now, rawForSig)
		if err != nil {
			t.Fatalf("SignWebhook: %v", err)
		}
		r := httptest.NewRequest(http.MethodPost, "http://localhost/webhooks/resend", body)
		if unknownLength {
			r.ContentLength = -1
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("svix-id", id)
		r.Header.Set("svix-timestamp", strconv.FormatInt(now.Unix(), 10))
		r.Header.Set("svix-signature", sig)
		return r
	}

	// 1. Lease renewal: listener runs longer than WebhookLockTTL (120ms), concurrent delivery at 220ms must still be blocked (503).
	slowPayload := []byte(`{"type":"email.delivered","data":{"email_id":"em_slow"}}`)
	reqSlow := makeSignedReq("wh_slow_lease", bytes.NewReader(slowPayload), slowPayload, false)
	recSlow := httptest.NewRecorder()
	doneSlow := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()

	go func() {
		defer close(doneSlow)
		app.ServeHTTP(recSlow, reqSlow)
	}()

	select {
	case <-started:
	case <-doneSlow:
		t.Fatalf("slow request returned early: %d %s", recSlow.Code, recSlow.Body.String())
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for slow listener")
	}

	// Sleep beyond the 120ms initial lease TTL so renewal must have extended it.
	time.Sleep(240 * time.Millisecond)

	recConcurrent := httptest.NewRecorder()
	app.ServeHTTP(recConcurrent, makeSignedReq("wh_slow_lease", bytes.NewReader(slowPayload), slowPayload, false))
	if recConcurrent.Code != http.StatusServiceUnavailable {
		t.Fatalf("delivery after initial lease TTL must still see 503 due to lease renewal, got %d (%s)", recConcurrent.Code, recConcurrent.Body.String())
	}

	unblock()
	select {
	case <-doneSlow:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for slow request completion")
	}
	if recSlow.Code != http.StatusOK {
		t.Fatalf("slow request status = %d, want 200 (%s)", recSlow.Code, recSlow.Body.String())
	}

	// 2. Partial processing retries must NOT re-execute already-completed stages.
	partialPayload := []byte(`{"type":"email.delivered","data":{"email_id":"em_partial"}}`)
	rec1 := httptest.NewRecorder()
	app.ServeHTTP(rec1, makeSignedReq("wh_partial_1", bytes.NewReader(partialPayload), partialPayload, false))
	if rec1.Code != http.StatusInternalServerError {
		t.Fatalf("attempt 1 status = %d, want 500", rec1.Code)
	}
	rec2 := httptest.NewRecorder()
	app.ServeHTTP(rec2, makeSignedReq("wh_partial_1", bytes.NewReader(partialPayload), partialPayload, false))
	if rec2.Code != http.StatusInternalServerError {
		t.Fatalf("attempt 2 status = %d, want 500", rec2.Code)
	}
	rec3 := httptest.NewRecorder()
	app.ServeHTTP(rec3, makeSignedReq("wh_partial_1", bytes.NewReader(partialPayload), partialPayload, false))
	if rec3.Code != http.StatusOK {
		t.Fatalf("attempt 3 status = %d, want 200 (%s)", rec3.Code, rec3.Body.String())
	}
	if receivedCount.Load() != 1 {
		t.Fatalf("catch-all listener ran %d times across retries, want exactly 1", receivedCount.Load())
	}
	if typedCount.Load() != 2 {
		t.Fatalf("typed listener ran %d times (1 fail + 1 success expected), got %d", typedCount.Load(), typedCount.Load())
	}
	if callbackCount.Load() != 2 {
		t.Fatalf("callback ran %d times (1 fail + 1 success expected), got %d", callbackCount.Load(), callbackCount.Load())
	}
	if gotRaw, _ := rawFromTyped.Load().(string); !strings.HasPrefix(gotRaw, "{") {
		t.Fatalf("typed listener saw mutated Raw bytes: %q", gotRaw)
	}

	// 3. Body size boundary: exactly 4 MiB succeeds, 4 MiB + 1 byte (with unknown Content-Length) returns 413.
	const maxSize = 4 << 20
	prefix := `{"type":"email.delivered","data":{"email_id":"em_big","pad":"`
	suffix := `"}}`
	exactPad := maxSize - len(prefix) - len(suffix)
	exactBody := []byte(fmt.Sprintf("%s%s%s", prefix, strings.Repeat("a", exactPad), suffix))
	if len(exactBody) != maxSize {
		t.Fatalf("exactBody len = %d, want %d", len(exactBody), maxSize)
	}
	recExact := httptest.NewRecorder()
	app.ServeHTTP(recExact, makeSignedReq("wh_exact_4m", bytes.NewReader(exactBody), exactBody, true))
	if recExact.Code != http.StatusOK {
		t.Fatalf("exact 4 MiB webhook status = %d, want 200 (%s)", recExact.Code, recExact.Body.String())
	}

	overBody := []byte(fmt.Sprintf("%s%s%s", prefix, strings.Repeat("a", exactPad+1), suffix))
	if len(overBody) != maxSize+1 {
		t.Fatalf("overBody len = %d, want %d", len(overBody), maxSize+1)
	}
	recOver := httptest.NewRecorder()
	app.ServeHTTP(recOver, makeSignedReq("wh_over_4m", bytes.NewReader(overBody), overBody, true))
	if recOver.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("4 MiB + 1 byte webhook status = %d, want 413 (%s)", recOver.Code, recOver.Body.String())
	}
}
