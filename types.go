package resend

import (
	"errors"
	"fmt"
	"net/http"

	"go.laravel.com/mail"
)

// Sentinel errors returned by resend client operations.
var (
	ErrInvalidConfig  = errors.New("resend: invalid configuration")
	ErrInvalidRequest = errors.New("resend: invalid request")
	ErrAPI            = errors.New("resend: API error")
	ErrHTTP           = errors.New("resend: HTTP request failed")
)

// APIError represents an error returned by the Resend REST API.
type APIError struct {
	HTTPStatus int    `json:"statusCode"`
	Name       string `json:"name"`
	Message    string `json:"message"`
}

func (e *APIError) Error() string {
	return fmt.Sprintf("resend: API error (%d, %s): %s", e.HTTPStatus, e.Name, e.Message)
}

func (e *APIError) Unwrap() error { return ErrAPI }

// StatusCode returns the HTTP status code for Laravel web error rendering.
func (e *APIError) StatusCode() int { return http.StatusBadGateway }

// Permanent reports whether retrying cannot succeed (4xx except 408, 429, and
// transient 409 conflicts; 409 invalid_idempotent_request is permanent).
func (e *APIError) Permanent() bool {
	if e.HTTPStatus == http.StatusConflict {
		return e.Name == "invalid_idempotent_request"
	}
	return e.HTTPStatus >= 400 && e.HTTPStatus < 500 &&
		e.HTTPStatus != http.StatusRequestTimeout &&
		e.HTTPStatus != http.StatusTooManyRequests
}

// Tag is a Resend email metadata key-value tag.
type Tag struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Attachment represents a file or inline attachment for Resend POST /emails.
type Attachment struct {
	Filename    string `json:"filename"`
	Content     string `json:"content,omitempty"`
	Path        string `json:"path,omitempty"`
	ContentType string `json:"content_type,omitempty"`
	ContentID   string `json:"content_id,omitempty"`
}

// Template renders an email using a Resend-hosted template. Implements mail.TransportOption.
type Template struct {
	ID        string         `json:"id"`
	Variables map[string]any `json:"variables,omitempty"`
}

// TransportOption implements go.laravel.com/mail.TransportOption.
func (Template) TransportOption() string { return "resend.template" }

// Topic associates an email with a Resend subscription topic. Implements mail.TransportOption.
type Topic struct {
	ID string `json:"id"`
}

// TransportOption implements go.laravel.com/mail.TransportOption.
func (Topic) TransportOption() string { return "resend.topic" }

// SendEmailRequest is the payload for POST /emails and elements of POST /emails/batch.
type SendEmailRequest struct {
	From           string            `json:"from"`
	To             []string          `json:"to"`
	Subject        string            `json:"subject,omitempty"`
	HTML           string            `json:"html,omitempty"`
	Text           string            `json:"text,omitempty"`
	CC             []string          `json:"cc,omitempty"`
	BCC            []string          `json:"bcc,omitempty"`
	ReplyTo        []string          `json:"reply_to,omitempty"`
	ScheduledAt    string            `json:"scheduled_at,omitempty"`
	Headers        map[string]string `json:"headers,omitempty"`
	Tags           []Tag             `json:"tags,omitempty"`
	Attachments    []Attachment      `json:"attachments,omitempty"`
	Template       *Template         `json:"template,omitempty"`
	TopicID        string            `json:"topic_id,omitempty"`
	IdempotencyKey string            `json:"-"`
}

// SendEmailResponse is returned by POST /emails and POST /emails/{id}/cancel.
type SendEmailResponse struct {
	ID string `json:"id"`
}

// BatchSendResponse is returned by POST /emails/batch.
type BatchSendResponse struct {
	Data []SendEmailResponse `json:"data"`
}

// EmailDetail is returned by GET /emails/{id}.
type EmailDetail struct {
	ID          string   `json:"id"`
	From        string   `json:"from,omitempty"`
	To          []string `json:"to,omitempty"`
	Subject     string   `json:"subject,omitempty"`
	CreatedAt   string   `json:"created_at,omitempty"`
	LastEvent   string   `json:"last_event,omitempty"`
	ScheduledAt string   `json:"scheduled_at,omitempty"`
}

// UpsertContactRequest is the payload for POST /audiences/{audience_id}/contacts.
type UpsertContactRequest struct {
	Email        string `json:"email"`
	FirstName    string `json:"first_name,omitempty"`
	LastName     string `json:"last_name,omitempty"`
	Unsubscribed *bool  `json:"unsubscribed,omitempty"`
}

// Contact represents a contact in a Resend audience.
type Contact struct {
	ID           string `json:"id"`
	Email        string `json:"email,omitempty"`
	Unsubscribed *bool  `json:"unsubscribed,omitempty"`
	Object       string `json:"object,omitempty"`
}

// Audience represents a Resend audience.
type Audience struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	CreatedAt string `json:"created_at,omitempty"`
}

// Domain represents a Resend sending domain.
type Domain struct {
	ID     string         `json:"id"`
	Name   string         `json:"name"`
	Status string         `json:"status,omitempty"`
	Region string         `json:"region,omitempty"`
	Extra  map[string]any `json:"extra,omitempty"`
}

var (
	_ mail.TransportOption = Template{}
	_ mail.TransportOption = Topic{}
)
