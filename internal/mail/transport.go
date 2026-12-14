package mail

import (
	"context"
	"log/slog"
	"slices"
	"sync"
)

// Transport delivers one outgoing email message.
type Transport interface {
	Send(ctx context.Context, msg Message) error
}

// LogTransport is a development transport that logs only the recipient and subject.
// It never logs the message body, links, or attachments because they may contain signing
// tokens or sign-in links.
type LogTransport struct {
	logger *slog.Logger
}

// NewLogTransport returns a LogTransport writing to logger (or slog.Default() when nil).
func NewLogTransport(logger *slog.Logger) *LogTransport {
	if logger == nil {
		logger = slog.Default()
	}
	return &LogTransport{logger: logger}
}

// Send validates the message headers and logs only the recipient email and subject.
func (t *LogTransport) Send(ctx context.Context, msg Message) error {
	if err := msg.ValidateHeaders(false); err != nil {
		return err
	}
	t.logger.InfoContext(ctx, "mail (log transport)",
		"to", msg.To.Email,
		"subject", msg.Subject,
	)
	return nil
}

// MemoryTransport records sent messages in memory for tests. It is safe for concurrent use.
type MemoryTransport struct {
	mu       sync.Mutex
	sent     []Message
	sendFunc func(ctx context.Context, msg Message) error
}

// NewMemoryTransport returns an empty MemoryTransport.
func NewMemoryTransport() *MemoryTransport {
	return &MemoryTransport{}
}

// SetSendFunc installs an optional hook invoked on every Send call. When it returns an error,
// the message is not recorded as sent.
func (t *MemoryTransport) SetSendFunc(fn func(ctx context.Context, msg Message) error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.sendFunc = fn
}

// Send validates the message headers, calls any configured hook, and records a deep copy of msg.
func (t *MemoryTransport) Send(ctx context.Context, msg Message) error {
	if err := msg.ValidateHeaders(false); err != nil {
		return err
	}
	t.mu.Lock()
	fn := t.sendFunc
	t.mu.Unlock()

	if fn != nil {
		if err := fn(ctx, cloneMessage(msg)); err != nil {
			return err
		}
	}

	t.mu.Lock()
	t.sent = append(t.sent, cloneMessage(msg))
	t.mu.Unlock()
	return nil
}

// Sent returns a snapshot copy of all delivered messages in send order.
func (t *MemoryTransport) Sent() []Message {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]Message, len(t.sent))
	for i, m := range t.sent {
		out[i] = cloneMessage(m)
	}
	return out
}

// Count returns the number of delivered messages.
func (t *MemoryTransport) Count() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.sent)
}

// Reset clears all recorded messages.
func (t *MemoryTransport) Reset() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.sent = nil
}

func cloneMessage(m Message) Message {
	if m.ReplyTo != nil {
		cp := *m.ReplyTo
		m.ReplyTo = &cp
	}
	if len(m.Attachments) > 0 {
		atts := make([]Attachment, len(m.Attachments))
		for i, a := range m.Attachments {
			a.Data = slices.Clone(a.Data)
			atts[i] = a
		}
		m.Attachments = atts
	}
	if len(m.BlobAttachments) > 0 {
		m.BlobAttachments = slices.Clone(m.BlobAttachments)
	}
	if len(m.FallbackLinks) > 0 {
		m.FallbackLinks = slices.Clone(m.FallbackLinks)
	}
	return m
}
