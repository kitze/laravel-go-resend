package resend_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"go.laravel.com/config"
	"go.laravel.com/mail"

	mailkit "github.com/kitze/laravel-go-mail-kit"
	"github.com/kitze/laravel-go-resend"
)

func TestResendFromDefaultsAndDisplayNameNormalization(t *testing.T) {
	t.Parallel()

	// 1. Env precedence: RESEND_FROM_ADDRESS > RESEND_FROM > RESEND_FROM_EMAIL > EMAIL_FROM > MAIL_FROM_ADDRESS.
	env1 := config.NewEnv(map[string]string{
		"MAIL_FROM_ADDRESS": "mail@example.com",
		"MAIL_FROM_NAME":    "Mail Name",
		"RESEND_FROM":       "Resend Brand <hi@brand.dev>",
	})
	cfg1 := resend.ConfigFromEnv(env1)
	if got := cfg1.DefaultFrom(); got.Email != "hi@brand.dev" || got.Name != "Resend Brand" {
		t.Fatalf("cfg1.DefaultFrom() = %+v", got)
	}
	if got := cfg1.DefaultFromString(); got != `"Resend Brand" <hi@brand.dev>` {
		t.Fatalf("cfg1.DefaultFromString() = %q", got)
	}

	env2 := config.NewEnv(map[string]string{
		"MAIL_FROM_ADDRESS": "hello@example.com",
		"MAIL_FROM_NAME":    "Acme App",
	})
	cfg2 := resend.ConfigFromEnv(env2)
	if got := cfg2.DefaultFromString(); got != `"Acme App" <hello@example.com>` {
		t.Fatalf("cfg2.DefaultFromString() = %q", got)
	}

	if got := resend.FormatFrom("hello@example.com", "Kitze"); got != `"Kitze" <hello@example.com>` {
		t.Fatalf("resend.FormatFrom = %q", got)
	}
	if got := resend.NormalizeFrom("Display <a@b.com>", "Fallback"); got.Name != "Display" || got.Email != "a@b.com" {
		t.Fatalf("resend.NormalizeFrom = %+v", got)
	}

	// 2. End-to-end across SendEmail, SendBatch, Client.Send, and Transport.Send.
	var mu sync.Mutex
	var singleFroms []string
	var batchFroms []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/emails":
			var body struct {
				From string `json:"from"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			singleFroms = append(singleFroms, body.From)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "em_ok"})
		case "/emails/batch":
			var items []struct {
				From string `json:"from"`
			}
			_ = json.NewDecoder(r.Body).Decode(&items)
			mu.Lock()
			for _, it := range items {
				batchFroms = append(batchFroms, it.From)
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]any{{"id": "b1"}, {"id": "b2"}}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	cfg := resend.DefaultConfig("re_test_123")
	cfg.APIBaseURL = srv.URL
	cfg.AllowInsecureAPIURL = true
	cfg.FromAddress = "hello@kaching.app"
	cfg.FromName = "Kaching"
	client := resend.NewClient(cfg)

	// (a) SendEmail with empty From inherits Config default.
	if _, err := client.SendEmail(context.Background(), resend.SendEmailRequest{
		To: []string{"alice@example.com"}, Subject: "Default", Text: "hi",
	}); err != nil {
		t.Fatalf("SendEmail default from: %v", err)
	}

	// (b) SendEmail with explicit display-name string normalizes cleanly.
	if _, err := client.SendEmail(context.Background(), resend.SendEmailRequest{
		From: "  Perkz Team <hi@perkz.to> ", To: []string{"alice@example.com"}, Subject: "Norm", Text: "hi",
	}); err != nil {
		t.Fatalf("SendEmail normalized from: %v", err)
	}

	// (c) Client.Send with empty From inherits Config default, and embedded From normalizes cleanly.
	if _, err := client.Send(context.Background(), mailkit.Message{
		To: []mailkit.Address{mailkit.Addr("alice@example.com")}, Subject: "MK Default", Text: "hi",
	}); err != nil {
		t.Fatalf("Client.Send default from: %v", err)
	}
	if _, err := client.Send(context.Background(), mailkit.Message{
		From: mailkit.Addr("Sizzy <contact@sizzy.co>"), To: []mailkit.Address{mailkit.Addr("alice@example.com")}, Subject: "MK Embedded", Text: "hi",
	}); err != nil {
		t.Fatalf("Client.Send embedded from: %v", err)
	}

	// (d) Transport.Send with empty email.From inherits Config default.
	if err := client.Transport().Send(context.Background(), &mail.Email{
		To: []mail.Address{mail.Addr("alice@example.com")}, Subject: "Transport Default", Text: "hi",
	}); err != nil {
		t.Fatalf("Transport.Send default from: %v", err)
	}

	// (e) SendBatch applies default From without mutating caller slice.
	callerBatch := []resend.SendEmailRequest{
		{To: []string{"a@example.com"}, Subject: "1", Text: "one"},
		{From: "Custom <c@example.com>", To: []string{"b@example.com"}, Subject: "2", Text: "two"},
	}
	if _, err := client.SendBatch(context.Background(), callerBatch, "idem_batch_from"); err != nil {
		t.Fatalf("SendBatch: %v", err)
	}
	if callerBatch[0].From != "" {
		t.Fatalf("SendBatch mutated caller slice: %+v", callerBatch)
	}

	// (f) Client with NO default From and empty req.From still fails validation.
	noDefCfg := resend.DefaultConfig("re_test_123")
	noDefCfg.APIBaseURL = srv.URL
	noDefCfg.AllowInsecureAPIURL = true
	noDefClient := resend.NewClient(noDefCfg)
	if _, err := noDefClient.SendEmail(context.Background(), resend.SendEmailRequest{
		To: []string{"a@example.com"}, Subject: "No From", Text: "hi",
	}); !errors.Is(err, resend.ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest when both req.From and default are empty, got %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	wantSingles := []string{
		`"Kaching" <hello@kaching.app>`,
		`"Perkz Team" <hi@perkz.to>`,
		`"Kaching" <hello@kaching.app>`,
		`"Sizzy" <contact@sizzy.co>`,
		`"Kaching" <hello@kaching.app>`,
	}
	if len(singleFroms) != len(wantSingles) {
		t.Fatalf("singleFroms = %#v, want %#v", singleFroms, wantSingles)
	}
	for i, w := range wantSingles {
		if singleFroms[i] != w {
			t.Fatalf("singleFroms[%d] = %q, want %q", i, singleFroms[i], w)
		}
	}
	if len(batchFroms) != 2 || batchFroms[0] != `"Kaching" <hello@kaching.app>` || batchFroms[1] != `"Custom" <c@example.com>` {
		t.Fatalf("batchFroms = %#v", batchFroms)
	}
}
