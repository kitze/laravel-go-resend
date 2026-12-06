package resend

import (
	"encoding/json"
	"time"
)

// Resend webhook event type constants.
const (
	EventTypeEmailSent            = "email.sent"
	EventTypeEmailDelivered       = "email.delivered"
	EventTypeEmailDeliveryDelayed = "email.delivery_delayed"
	EventTypeEmailBounced         = "email.bounced"
	EventTypeEmailComplained      = "email.complained"
	EventTypeEmailOpened          = "email.opened"
	EventTypeEmailClicked         = "email.clicked"
)

// WebhookReceivedEvent is dispatched for every verified Resend webhook delivery.
type WebhookReceivedEvent struct {
	WebhookID        string          `json:"webhook_id"`
	WebhookTimestamp int64           `json:"webhook_timestamp"`
	EventType        string          `json:"event_type"`
	Data             map[string]any  `json:"data"`
	Raw              json.RawMessage `json:"raw"`
}

// EmailSentEvent is dispatched for `email.sent`.
type EmailSentEvent struct {
	WebhookID        string          `json:"webhook_id"`
	WebhookTimestamp int64           `json:"webhook_timestamp"`
	EmailID          string          `json:"email_id"`
	From             string          `json:"from,omitempty"`
	To               []string        `json:"to,omitempty"`
	Subject          string          `json:"subject,omitempty"`
	Raw              json.RawMessage `json:"raw"`
}

// EmailDeliveredEvent is dispatched for `email.delivered`.
type EmailDeliveredEvent struct {
	WebhookID        string          `json:"webhook_id"`
	WebhookTimestamp int64           `json:"webhook_timestamp"`
	EmailID          string          `json:"email_id"`
	From             string          `json:"from,omitempty"`
	To               []string        `json:"to,omitempty"`
	Subject          string          `json:"subject,omitempty"`
	Raw              json.RawMessage `json:"raw"`
}

// EmailDeliveryDelayedEvent is dispatched for `email.delivery_delayed`.
type EmailDeliveryDelayedEvent struct {
	WebhookID        string          `json:"webhook_id"`
	WebhookTimestamp int64           `json:"webhook_timestamp"`
	EmailID          string          `json:"email_id"`
	To               []string        `json:"to,omitempty"`
	Raw              json.RawMessage `json:"raw"`
}

// EmailBouncedEvent is dispatched for `email.bounced`.
type EmailBouncedEvent struct {
	WebhookID        string          `json:"webhook_id"`
	WebhookTimestamp int64           `json:"webhook_timestamp"`
	EmailID          string          `json:"email_id"`
	To               []string        `json:"to,omitempty"`
	BounceType       string          `json:"bounce_type,omitempty"`
	BounceSubType    string          `json:"bounce_sub_type,omitempty"`
	BounceMessage    string          `json:"bounce_message,omitempty"`
	Raw              json.RawMessage `json:"raw"`
}

// EmailComplainedEvent is dispatched for `email.complained`.
type EmailComplainedEvent struct {
	WebhookID        string          `json:"webhook_id"`
	WebhookTimestamp int64           `json:"webhook_timestamp"`
	EmailID          string          `json:"email_id"`
	To               []string        `json:"to,omitempty"`
	Raw              json.RawMessage `json:"raw"`
}

// EmailOpenedEvent is dispatched for `email.opened`.
type EmailOpenedEvent struct {
	WebhookID        string          `json:"webhook_id"`
	WebhookTimestamp int64           `json:"webhook_timestamp"`
	EmailID          string          `json:"email_id"`
	To               []string        `json:"to,omitempty"`
	Raw              json.RawMessage `json:"raw"`
}

// EmailClickedEvent is dispatched for `email.clicked`.
type EmailClickedEvent struct {
	WebhookID        string          `json:"webhook_id"`
	WebhookTimestamp int64           `json:"webhook_timestamp"`
	EmailID          string          `json:"email_id"`
	To               []string        `json:"to,omitempty"`
	ClickLink        string          `json:"click_link,omitempty"`
	IPAddress        string          `json:"ip_address,omitempty"`
	UserAgent        string          `json:"user_agent,omitempty"`
	Raw              json.RawMessage `json:"raw"`
}

// ParsedWebhookEvent holds both the catch-all WebhookReceivedEvent and the
// concrete typed event value (nil for unrecognized event types).
type ParsedWebhookEvent struct {
	WebhookID string
	Timestamp time.Time
	Type      string
	Received  WebhookReceivedEvent
	Typed     any
}
