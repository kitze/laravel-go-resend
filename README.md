# laravel-go-resend

[![Go Reference](https://pkg.go.dev/badge/github.com/kitze/laravel-go-resend.svg)](https://pkg.go.dev/github.com/kitze/laravel-go-resend)
[![Go](https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Resend REST API client (/emails, /emails/batch), verified Svix/Standard Webhooks handler, typed email events, and mail.Transport for Laravel for Go.

Built for [Laravel for Go (`go.laravel.com`)](https://go.laravel.com).

## Installation

```bash
go get github.com/kitze/laravel-go-resend
```

## Key Features

- Resend REST API client supporting single sends, batch sends (`/emails/batch`), attachments, and tags.
- Verified Svix / Standard Webhooks HMAC-SHA256 webhook handler with replay protection and deduplication.
- Typed webhook event payloads (`EmailSentEvent`, `EmailDeliveredEvent`, `EmailBouncedEvent`, `EmailComplainedEvent`, `EmailOpenedEvent`, `EmailClickedEvent`).
- Drop-in `go.laravel.com/mail` `Transport` and `laravel-go-mail-kit` `Mailer` adapter.

## Quick Start

Register the package in your Laravel for Go `bootstrap/app.go`:

```go
package bootstrap

import (
	"github.com/kitze/laravel-go-resend"
	laravel "go.laravel.com"
)

func Options() laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{
			resend.New(),
		},
	}
}

// Retrieve inside any handler:
// client := resend.From(r)
```

## Verification

```bash
go vet ./...
go test -race -count=1 ./...
```

## License

MIT — see [LICENSE](LICENSE).
