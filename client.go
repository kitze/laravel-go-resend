package resend

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"

	"go.laravel.com/mail"
	laravelresend "go.laravel.com/mail/resend"

	"github.com/kitze/laravel-go-mail-kit"
)

// Client is a typed HTTP client for the Resend REST API.
// It implements mailkit.Mailer directly and exposes Transport() for go.laravel.com/mail.Transport.
type Client struct {
	cfg        Config
	httpClient *http.Client
}

// NewClient constructs a Resend Client from cfg.
func NewClient(cfg Config) *Client {
	var hc *http.Client
	if cfg.HTTPClient == nil {
		hc = &http.Client{
			Timeout: cfg.EffectiveTimeout(),
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	} else {
		copied := *cfg.HTTPClient
		if copied.CheckRedirect == nil {
			copied.CheckRedirect = func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			}
		}
		hc = &copied
	}
	return &Client{
		cfg:        cfg,
		httpClient: hc,
	}
}

// Config returns a copy of the client's Config.
func (c *Client) Config() Config { return c.cfg }

// Transport returns a go.laravel.com/mail.Transport backed by c.
func (c *Client) Transport() *Transport { return NewTransport(c) }

// Send implements mailkit.Mailer using Resend POST /emails.
func (c *Client) Send(ctx context.Context, msg mailkit.Message) (mailkit.SendResult, error) {
	msg.From = mailkit.ResolveFrom(msg.From, c.cfg.FromAddress, c.cfg.FromName)
	if err := mailkit.ValidateMessage(msg); err != nil {
		return mailkit.SendResult{}, err
	}

	req := SendEmailRequest{
		From:           msg.From.String(),
		To:             formatMailkitAddresses(msg.To),
		CC:             formatMailkitAddresses(msg.CC),
		BCC:            formatMailkitAddresses(msg.BCC),
		ReplyTo:        formatMailkitAddresses(msg.ReplyTo),
		Subject:        msg.Subject,
		HTML:           msg.HTML,
		Text:           msg.Text,
		Headers:        sanitizeCustomHeaders(msg.Headers),
		IdempotencyKey: strings.TrimSpace(msg.IdempotencyKey),
	}
	for _, k := range slices.Sorted(maps.Keys(msg.Tags)) {
		req.Tags = append(req.Tags, Tag{Name: k, Value: msg.Tags[k]})
	}
	for _, att := range msg.Attachments {
		entry := Attachment{
			Filename:    att.Filename,
			ContentType: att.EffectiveContentType(),
			ContentID:   att.ContentID,
			Path:        strings.TrimSpace(att.Path),
		}
		if entry.Path != "" {
			parsed, err := url.Parse(entry.Path)
			if err != nil || !strings.EqualFold(parsed.Scheme, "https") || parsed.Hostname() == "" || parsed.User != nil {
				return mailkit.SendResult{}, fmt.Errorf("%w: attachment %q path must be an https:// URL without embedded credentials", ErrInvalidRequest, att.Filename)
			}
		} else {
			entry.Content = base64.StdEncoding.EncodeToString(att.Data)
		}
		req.Attachments = append(req.Attachments, entry)
	}

	resp, err := c.SendEmail(ctx, req)
	if err != nil {
		return mailkit.SendResult{}, err
	}
	return mailkit.SendResult{
		ID:       resp.ID,
		Provider: "resend",
		SentAt:   time.Now().UTC(),
	}, nil
}

func sanitizeCustomHeaders(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := maps.Clone(in)
	for name := range out {
		switch strings.ToLower(name) {
		case "bcc", "cc", "content-transfer-encoding", "content-type", "date",
			"from", "message-id", "mime-version", "reply-to", "sender", "subject", "to":
			delete(out, name)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// SendEmail sends a single transactional or scheduled email (POST /emails).
// If req.From is empty, Config.DefaultFromString() is applied when configured.
func (c *Client) SendEmail(ctx context.Context, req SendEmailRequest) (SendEmailResponse, error) {
	req.From = c.resolveFromString(req.From)
	if err := validateEmailRequest(req); err != nil {
		return SendEmailResponse{}, err
	}
	status, body, err := c.doJSON(ctx, http.MethodPost, "/emails", req, req.IdempotencyKey)
	if err != nil {
		return SendEmailResponse{}, err
	}
	result, err := parseJSONResponse[SendEmailResponse](status, body)
	if err != nil {
		return SendEmailResponse{}, err
	}
	if strings.TrimSpace(result.ID) == "" {
		return SendEmailResponse{}, &APIError{
			HTTPStatus: status,
			Name:       "unexpected_response",
			Message:    "Resend response is missing an email ID",
		}
	}
	return result, nil
}

// SendBatch sends 1..=100 emails in a single batch (POST /emails/batch).
// Any email with an empty From inherits Config.DefaultFromString() when configured.
func (c *Client) SendBatch(ctx context.Context, emails []SendEmailRequest, idempotencyKey string) (BatchSendResponse, error) {
	if len(emails) == 0 || len(emails) > MaxBatchEmails {
		return BatchSendResponse{}, fmt.Errorf("%w: batch size must be between 1 and %d emails", ErrInvalidRequest, MaxBatchEmails)
	}
	normalized := slices.Clone(emails)
	for i := range normalized {
		if strings.TrimSpace(normalized[i].IdempotencyKey) != "" {
			return BatchSendResponse{}, fmt.Errorf("%w: email[%d]: use the batch-level idempotency key", ErrInvalidRequest, i)
		}
		normalized[i].From = c.resolveFromString(normalized[i].From)
		if err := validateEmailRequest(normalized[i]); err != nil {
			return BatchSendResponse{}, fmt.Errorf("email[%d]: %w", i, err)
		}
	}
	status, body, err := c.doJSON(ctx, http.MethodPost, "/emails/batch", normalized, idempotencyKey)
	if err != nil {
		return BatchSendResponse{}, err
	}
	result, err := parseJSONResponse[BatchSendResponse](status, body)
	if err != nil {
		return BatchSendResponse{}, err
	}
	if len(result.Data) != len(normalized) {
		return BatchSendResponse{}, &APIError{
			HTTPStatus: status,
			Name:       "unexpected_response",
			Message:    fmt.Sprintf("Resend batch result count (%d) does not match request (%d)", len(result.Data), len(normalized)),
		}
	}
	for i, item := range result.Data {
		if strings.TrimSpace(item.ID) == "" {
			return BatchSendResponse{}, &APIError{
				HTTPStatus: status,
				Name:       "unexpected_response",
				Message:    fmt.Sprintf("Missing email ID at batch index %d", i),
			}
		}
	}
	return result, nil
}

func (c *Client) resolveFromString(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return c.cfg.DefaultFromString()
	}
	return mailkit.FormatFrom(trimmed, "")
}

// GetEmail fetches delivery status and metadata for an email (GET /emails/{id}).
func (c *Client) GetEmail(ctx context.Context, emailID string) (EmailDetail, error) {
	seg, err := encodePathSegment(emailID, "email_id")
	if err != nil {
		return EmailDetail{}, err
	}
	status, body, err := c.doJSON(ctx, http.MethodGet, "/emails/"+seg, nil, "")
	if err != nil {
		return EmailDetail{}, err
	}
	result, err := parseJSONResponse[EmailDetail](status, body)
	if err != nil {
		return EmailDetail{}, err
	}
	if strings.TrimSpace(result.ID) == "" {
		return EmailDetail{}, &APIError{
			HTTPStatus: status,
			Name:       "unexpected_response",
			Message:    "Resend response is missing an email ID",
		}
	}
	return result, nil
}

// CancelEmail cancels a scheduled email (POST /emails/{id}/cancel).
func (c *Client) CancelEmail(ctx context.Context, emailID string) (SendEmailResponse, error) {
	seg, err := encodePathSegment(emailID, "email_id")
	if err != nil {
		return SendEmailResponse{}, err
	}
	status, body, err := c.doJSON(ctx, http.MethodPost, "/emails/"+seg+"/cancel", map[string]any{}, "")
	if err != nil {
		return SendEmailResponse{}, err
	}
	result, err := parseJSONResponse[SendEmailResponse](status, body)
	if err != nil {
		return SendEmailResponse{}, err
	}
	if strings.TrimSpace(result.ID) == "" {
		return SendEmailResponse{}, &APIError{
			HTTPStatus: status,
			Name:       "unexpected_response",
			Message:    "Resend response is missing an email ID",
		}
	}
	return result, nil
}

// UpsertContact creates or updates a contact in a Resend audience
// (POST /audiences/{audience_id}/contacts).
func (c *Client) UpsertContact(ctx context.Context, audienceID string, req UpsertContactRequest) (Contact, error) {
	audSeg, err := encodePathSegment(audienceID, "audience_id")
	if err != nil {
		return Contact{}, err
	}
	if strings.TrimSpace(req.Email) == "" {
		return Contact{}, fmt.Errorf("%w: contact email must not be empty", ErrInvalidRequest)
	}
	status, body, err := c.doJSON(ctx, http.MethodPost, "/audiences/"+audSeg+"/contacts", req, "")
	if err != nil {
		return Contact{}, err
	}
	result, err := parseJSONResponse[Contact](status, body)
	if err != nil {
		return Contact{}, err
	}
	if strings.TrimSpace(result.ID) == "" {
		return Contact{}, &APIError{
			HTTPStatus: status,
			Name:       "unexpected_response",
			Message:    "Resend response is missing a contact ID",
		}
	}
	return result, nil
}

// RemoveContact removes a contact by email or ID from a Resend audience
// (DELETE /audiences/{audience_id}/contacts/{contact}).
func (c *Client) RemoveContact(ctx context.Context, audienceID, contactEmailOrID string) error {
	audSeg, err := encodePathSegment(audienceID, "audience_id")
	if err != nil {
		return err
	}
	contactSeg, err := encodePathSegment(contactEmailOrID, "contact")
	if err != nil {
		return err
	}
	status, body, err := c.doJSON(ctx, http.MethodDelete, "/audiences/"+audSeg+"/contacts/"+contactSeg, nil, "")
	if err != nil {
		return err
	}
	if status >= 200 && status < 300 {
		return nil
	}
	return apiErrorFromResponse(status, body)
}

func (c *Client) doJSON(ctx context.Context, method, path string, payload any, idempotencyKey string) (int, []byte, error) {
	key, err := c.cfg.ValidateAPIKey()
	if err != nil {
		return 0, nil, err
	}
	base, err := c.cfg.ValidateAPIBaseURL()
	if err != nil {
		return 0, nil, err
	}

	var bodyReader io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return 0, nil, fmt.Errorf("%w: marshal request: %v", ErrInvalidRequest, err)
		}
		bodyReader = bytes.NewReader(raw)
	}

	reqCtx, cancel := context.WithTimeout(ctx, c.cfg.EffectiveTimeout())
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, method, base+path, bodyReader)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: %w", ErrHTTP, err)
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if idem := strings.TrimSpace(idempotencyKey); idem != "" {
		req.Header.Set("Idempotency-Key", idem)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: %w", ErrHTTP, err)
	}
	defer resp.Body.Close()

	const maxResponseBody = 4 << 20
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody+1))
	if err != nil {
		return 0, nil, fmt.Errorf("%w: read response: %w", ErrHTTP, err)
	}
	if len(respBody) > maxResponseBody {
		return 0, nil, fmt.Errorf("%w: response body exceeds %d bytes", ErrHTTP, maxResponseBody)
	}
	return resp.StatusCode, respBody, nil
}

func validateEmailRequest(req SendEmailRequest) error {
	if strings.TrimSpace(req.From) == "" {
		return fmt.Errorf("%w: from must not be empty", ErrInvalidRequest)
	}
	if len(req.To) == 0 {
		return fmt.Errorf("%w: at least one non-empty to recipient is required", ErrInvalidRequest)
	}
	for _, to := range req.To {
		if strings.TrimSpace(to) == "" {
			return fmt.Errorf("%w: to recipient must not be empty", ErrInvalidRequest)
		}
	}
	for i, att := range req.Attachments {
		hasContent := strings.TrimSpace(att.Content) != ""
		hasPath := strings.TrimSpace(att.Path) != ""
		if hasContent == hasPath {
			return fmt.Errorf("%w: attachment[%d] requires exactly one of content or path", ErrInvalidRequest, i)
		}
	}
	if req.Template != nil {
		if req.HTML != "" || req.Text != "" {
			return fmt.Errorf("%w: a Resend template supplies the body, so html/text cannot also be set", ErrInvalidRequest)
		}
		if strings.TrimSpace(req.Template.ID) == "" {
			return fmt.Errorf("%w: template.id must not be empty", ErrInvalidRequest)
		}
		return nil
	}
	if strings.TrimSpace(req.Subject) == "" {
		return fmt.Errorf("%w: subject must not be empty", ErrInvalidRequest)
	}
	if strings.TrimSpace(req.HTML) == "" && strings.TrimSpace(req.Text) == "" {
		return fmt.Errorf("%w: email must include html or text", ErrInvalidRequest)
	}
	return nil
}

func encodePathSegment(raw, field string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" ||
		trimmed == "." ||
		trimmed == ".." ||
		strings.ContainsAny(trimmed, `/\`) ||
		strings.ContainsFunc(trimmed, unicode.IsControl) {
		return "", fmt.Errorf("%w: invalid %s path segment", ErrInvalidRequest, field)
	}
	return url.PathEscape(trimmed), nil
}

func parseJSONResponse[T any](status int, body []byte) (T, error) {
	var zero T
	if status < 200 || status >= 300 {
		return zero, apiErrorFromResponse(status, body)
	}
	var out T
	if err := json.Unmarshal(body, &out); err != nil {
		return zero, &APIError{
			HTTPStatus: status,
			Name:       "unexpected_response",
			Message:    fmt.Sprintf("Resend returned HTTP %d with an unrecognised body: %s", status, truncateBody(body)),
		}
	}
	return out, nil
}

func apiErrorFromResponse(status int, body []byte) *APIError {
	var parsed struct {
		Name    string `json:"name"`
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &parsed) == nil && (parsed.Name != "" || parsed.Message != "") {
		name := parsed.Name
		if name == "" {
			name = "api_error"
		}
		msg := parsed.Message
		if msg == "" {
			msg = truncateBody(body)
		}
		return &APIError{HTTPStatus: status, Name: name, Message: msg}
	}
	return &APIError{
		HTTPStatus: status,
		Name:       "api_error",
		Message:    truncateBody(body),
	}
}

func truncateBody(body []byte) string {
	const limit = 240
	s := strings.TrimSpace(string(body))
	runes := []rune(s)
	if len(runes) <= limit {
		return s
	}
	return string(runes[:limit]) + "…"
}

func formatMailkitAddresses(in []mailkit.Address) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	for i, a := range in {
		out[i] = a.String()
	}
	return out
}

func formatLaravelAddresses(in []mail.Address) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	for i, a := range in {
		out[i] = a.String()
	}
	return out
}

// Transport implements go.laravel.com/mail.Transport backed by *Client.
type Transport struct {
	client *Client
}

// NewTransport constructs a go.laravel.com/mail.Transport backed by client.
func NewTransport(client *Client) *Transport {
	return &Transport{client: client}
}

// Client returns the underlying *Client.
func (t *Transport) Client() *Client { return t.client }

// Send delivers a rendered *mail.Email through Resend POST /emails.
func (t *Transport) Send(ctx context.Context, email *mail.Email) error {
	if t == nil || t.client == nil {
		return errors.New("resend: Transport has nil Client")
	}
	if email == nil {
		return fmt.Errorf("%w: nil email", ErrInvalidRequest)
	}

	resolvedFrom := mailkit.ResolveFrom(
		mailkit.Address{Name: email.From.Name, Email: email.From.Email},
		t.client.cfg.FromAddress,
		t.client.cfg.FromName,
	)
	req := SendEmailRequest{
		From:           resolvedFrom.String(),
		To:             formatLaravelAddresses(email.To),
		CC:             formatLaravelAddresses(email.CC),
		BCC:            formatLaravelAddresses(email.BCC),
		ReplyTo:        formatLaravelAddresses(email.ReplyTo),
		Subject:        email.Subject,
		HTML:           email.HTML,
		Text:           email.Text,
		Headers:        maps.Clone(email.Headers),
		IdempotencyKey: strings.TrimSpace(email.ID),
	}

	for _, name := range slices.Sorted(maps.Keys(email.Tags)) {
		req.Tags = append(req.Tags, Tag{Name: name, Value: email.Tags[name]})
	}

	remaining := int64(mail.AttachmentLimit)
	for _, file := range email.Attachments {
		entry := Attachment{
			Filename:    file.Name(),
			ContentType: file.ContentType(),
			ContentID:   file.ContentID(),
			Path:        file.URL(),
		}
		if entry.Path == "" {
			data, err := file.Read(ctx)
			if err != nil {
				return err
			}
			remaining -= int64(len(data))
			if remaining < 0 {
				return fmt.Errorf("resend: attachment %s exceeds %d MiB limit", file.Name(), mail.AttachmentLimit>>20)
			}
			entry.Content = base64.StdEncoding.EncodeToString(data)
		}
		req.Attachments = append(req.Attachments, entry)
	}

	if tmpl, ok, err := email.Option[Template](); err != nil {
		return err
	} else if ok {
		req.Template = &tmpl
	} else if ltmpl, ok, err := email.Option[laravelresend.Template](); err != nil {
		return err
	} else if ok {
		req.Template = &Template{ID: ltmpl.ID, Variables: ltmpl.Variables}
	}

	if topic, ok, err := email.Option[Topic](); err != nil {
		return err
	} else if ok {
		req.TopicID = topic.ID
	} else if ltopic, ok, err := email.Option[laravelresend.Topic](); err != nil {
		return err
	} else if ok {
		req.TopicID = ltopic.ID
	}

	_, err := t.client.SendEmail(ctx, req)
	return err
}

var (
	_ mailkit.Mailer = (*Client)(nil)
	_ mail.Transport = (*Transport)(nil)
)
