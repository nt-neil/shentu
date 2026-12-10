// Package netfail says why a request to a source outside this host failed
// as one of a few fixed kinds: no host, address, port, URL or text the far
// end chose (S-275-1 for the model; S-450-1 for the vulnerability feeds,
// whose errors reach the daily report and so Telegram: a proxy's host:port
// was in them).
package netfail

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
)

// Kind is why err, a failed request or a failed read of its answer, failed.
func Kind(err error) string {
	var e *Error
	var op *net.OpError
	var dnsErr *net.DNSError
	var nerr net.Error
	switch {
	case errors.As(err, &e):
		return e.Kind
	case errors.As(err, &op) && op.Op == "proxyconnect":
		return "proxy unreachable"
	case errors.As(err, &dnsErr):
		return "name lookup failed"
	case connRefused(err):
		return "connection refused"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &nerr) && nerr.Timeout():
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "context canceled"
	case strings.Contains(err.Error(), "tls:") || strings.Contains(err.Error(), "x509:"):
		return "TLS failed"
	}
	return "connection failed"
}

// Error is a failed connection said by its kind only.
type Error struct{ Kind string }

func (e *Error) Error() string { return "cannot connect: " + e.Kind }

// Wrap is err as an *Error; nil stays nil.
func Wrap(err error) error {
	var e *Error
	if err == nil || errors.As(err, &e) {
		return err
	}
	return &Error{Kind(err)}
}

// Body is an answer's body whose read errors (a reset mid-answer names both
// ends' addresses) are said by kind too; the end of the body is not one.
func Body(rc io.ReadCloser) io.ReadCloser { return body{rc} }

type body struct{ io.ReadCloser }

func (b body) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		err = Wrap(err)
	}
	return n, err
}
