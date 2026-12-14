package mail

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/VisiOffice/sign/internal/blob"
	"github.com/VisiOffice/sign/internal/jobs"
	"github.com/VisiOffice/sign/internal/store"
)

// Job kinds registered with internal/jobs.
const (
	JobKindSend  = "mail.send"
	JobKindPurge = "mail.purge"
)

// BodyRetention is how long sent email bodies are retained in mail_outbox before being cleared.
const BodyRetention = 30 * 24 * time.Hour

// Status is the delivery state of an outbox row.
type Status string

// Outbox row statuses.
const (
	StatusQueued Status = "queued"
	StatusSent   Status = "sent"
	StatusFailed Status = "failed"
)

// OutboxRecord is one row of mail_outbox.
type OutboxRecord struct {
	ID            string
	Kind          string
	From          Address
	ReplyTo       *Address
	To            Address
	Subject       string
	BodyText      string
	BodyHTML      string
	Attachments   []BlobAttachment
	FallbackLinks []Link
	Status        Status
	Attempts      int
	LastError     string
	CreatedAt     time.Time
	SentAt        *time.Time
	BodyPurgedAt  *time.Time
}

type sendJobPayload struct {
	OutboxID string `json:"outbox_id"`
}

// Enqueue writes msg to mail_outbox and enqueues a "mail.send" job using q.
// Callers pass a *store.Tx so the email is queued atomically with the state change
// that triggered it. Attachments must be passed as BlobAttachments (blob keys + names),
// not inline bytes. It returns the outbox row ID.
func Enqueue(ctx context.Context, q store.Querier, msg Message) (string, error) {
	if len(msg.Attachments) > 0 {
		return "", fmt.Errorf("%w: use BlobAttachments (blob keys) for outbox enqueue, not inline bytes", ErrInvalidMessage)
	}
	if err := msg.ValidateHeaders(false); err != nil {
		return "", fmt.Errorf("mail: enqueue: %w", err)
	}
	if msg.Text == "" && msg.HTML == "" {
		return "", fmt.Errorf("mail: enqueue: %w: message body is empty", ErrInvalidMessage)
	}

	atts := msg.BlobAttachments
	if atts == nil {
		atts = []BlobAttachment{}
	}
	attsJSON, err := json.Marshal(atts)
	if err != nil {
		return "", fmt.Errorf("mail: enqueue: marshalling attachments: %w", err)
	}

	links := msg.FallbackLinks
	if links == nil {
		links = []Link{}
	}
	linksJSON, err := json.Marshal(links)
	if err != nil {
		return "", fmt.Errorf("mail: enqueue: marshalling fallback links: %w", err)
	}

	var replyToAddr, replyToName string
	if msg.ReplyTo != nil {
		replyToAddr = msg.ReplyTo.Email
		replyToName = msg.ReplyTo.Name
	}

	id := store.NewID()
	now := store.Now()
	_, err = q.ExecContext(ctx, `INSERT INTO mail_outbox (
		id, kind, from_addr, from_name, reply_to_addr, reply_to_name,
		to_addr, to_name, subject, body_text, body_html,
		attachments, fallback_links, status, attempts, created_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)`,
		id, msg.Kind, msg.From.Email, msg.From.Name, replyToAddr, replyToName,
		msg.To.Email, msg.To.Name, msg.Subject, msg.Text, msg.HTML,
		string(attsJSON), string(linksJSON), string(StatusQueued), now,
	)
	if err != nil {
		return "", fmt.Errorf("mail: enqueue: inserting outbox row: %w", err)
	}

	// Only the outbox ID goes into the job payload so bodies/tokens never copy into jobs.
	if _, err := jobs.Enqueue(ctx, q, JobKindSend, sendJobPayload{OutboxID: id}, jobs.EnqueueOptions{}); err != nil {
		return "", fmt.Errorf("mail: enqueue: scheduling job: %w", err)
	}
	return id, nil
}

// Get returns the outbox row with the given ID, or store.ErrNotFound.
func Get(ctx context.Context, q store.Querier, id string) (OutboxRecord, error) {
	attCol, linksCol := "attachments", "fallback_links"
	if q.Dialect() == store.Postgres {
		attCol, linksCol = "attachments::text", "fallback_links::text"
	}
	query := `SELECT id, kind, from_addr, from_name, reply_to_addr, reply_to_name,
		to_addr, to_name, subject, body_text, body_html, ` + attCol + `, ` + linksCol + `,
		status, attempts, last_error, created_at, sent_at, body_purged_at
		FROM mail_outbox WHERE id = ?`

	var (
		rec       OutboxRecord
		replyAddr string
		replyName string
		attsRaw   string
		linksRaw  string
		statusStr string
		lastErr   sql.NullString
		sentAt    sql.NullTime
		purgedAt  sql.NullTime
	)
	err := q.QueryRowContext(ctx, query, id).Scan(
		&rec.ID, &rec.Kind, &rec.From.Email, &rec.From.Name, &replyAddr, &replyName,
		&rec.To.Email, &rec.To.Name, &rec.Subject, &rec.BodyText, &rec.BodyHTML,
		&attsRaw, &linksRaw, &statusStr, &rec.Attempts, &lastErr,
		&rec.CreatedAt, &sentAt, &purgedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return OutboxRecord{}, fmt.Errorf("outbox %s: %w", id, store.ErrNotFound)
	}
	if err != nil {
		return OutboxRecord{}, fmt.Errorf("reading outbox %s: %w", id, err)
	}
	if replyAddr != "" || replyName != "" {
		rec.ReplyTo = &Address{Name: replyName, Email: replyAddr}
	}
	if err := json.Unmarshal([]byte(attsRaw), &rec.Attachments); err != nil {
		return OutboxRecord{}, fmt.Errorf("decoding outbox %s attachments: %w", id, err)
	}
	if err := json.Unmarshal([]byte(linksRaw), &rec.FallbackLinks); err != nil {
		return OutboxRecord{}, fmt.Errorf("decoding outbox %s fallback_links: %w", id, err)
	}
	rec.Status = Status(statusStr)
	rec.LastError = lastErr.String
	if sentAt.Valid {
		t := sentAt.Time
		rec.SentAt = &t
	}
	if purgedAt.Valid {
		t := purgedAt.Time
		rec.BodyPurgedAt = &t
	}
	return rec, nil
}

// PurgeExpiredBodies clears body_text, body_html and fallback_links for sent rows older than
// BodyRetention (30 days) relative to now, preserving all metadata. When now is zero,
// store.Now() is used. It returns the number of rows purged.
func PurgeExpiredBodies(ctx context.Context, q store.Querier, now time.Time) (int64, error) {
	if now.IsZero() {
		now = store.Now()
	} else {
		now = now.UTC().Truncate(time.Microsecond)
	}
	cutoff := now.Add(-BodyRetention)
	res, err := q.ExecContext(ctx, `UPDATE mail_outbox
		SET body_text = '', body_html = '', fallback_links = '[]', body_purged_at = ?
		WHERE status = ? AND sent_at IS NOT NULL AND sent_at <= ? AND body_purged_at IS NULL`,
		now, string(StatusSent), cutoff)
	if err != nil {
		return 0, fmt.Errorf("mail: purging expired outbox bodies: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("mail: counting purged outbox rows: %w", err)
	}
	return n, nil
}

// OutboxOptions configure an Outbox worker.
type OutboxOptions struct {
	// Blobs is used to read BlobAttachments with SHA-256 verification.
	Blobs blob.Store
	// DefaultFrom is applied when an outbox row has no explicit From address.
	DefaultFrom Address
	// MaxAttachmentBytes caps total raw attachment bytes. Zero uses DefaultMaxAttachmentBytes.
	MaxAttachmentBytes int64
	// Logger receives delivery logs (never message bodies or tokens). Nil uses slog.Default().
	Logger *slog.Logger
}

// Outbox delivers queued mail_outbox rows through a Transport via internal/jobs.
type Outbox struct {
	db                 *store.DB
	transport          Transport
	blobs              blob.Store
	defaultFrom        Address
	maxAttachmentBytes int64
	log                *slog.Logger
}

// NewOutbox returns an Outbox worker bound to db and transport.
func NewOutbox(db *store.DB, transport Transport, opts OutboxOptions) *Outbox {
	maxBytes := opts.MaxAttachmentBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxAttachmentBytes
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Outbox{
		db:                 db,
		transport:          transport,
		blobs:              opts.Blobs,
		defaultFrom:        opts.DefaultFrom,
		maxAttachmentBytes: maxBytes,
		log:                logger.With("component", "mail.outbox"),
	}
}

// Register binds the "mail.send" and "mail.purge" handlers on q. Call before q.Start.
func (o *Outbox) Register(q *jobs.Queue) error {
	if err := q.Register(JobKindSend, o.HandleSend); err != nil {
		return err
	}
	if err := q.Register(JobKindPurge, o.HandlePurge); err != nil {
		return err
	}
	return nil
}

// HandlePurge is the jobs.Handler for "mail.purge".
func (o *Outbox) HandlePurge(ctx context.Context, _ jobs.Job) error {
	n, err := PurgeExpiredBodies(ctx, o.db, store.Now())
	if err != nil {
		return err
	}
	if n > 0 {
		o.log.InfoContext(ctx, "purged expired outbox bodies", "count", n)
	}
	return nil
}

// HandleSend is the jobs.Handler for "mail.send".
func (o *Outbox) HandleSend(ctx context.Context, job jobs.Job) error {
	var payload sendJobPayload
	if err := json.Unmarshal(job.Payload, &payload); err != nil || payload.OutboxID == "" {
		return jobs.Permanent(errors.New("mail: invalid mail.send job payload"))
	}

	rec, err := Get(ctx, o.db, payload.OutboxID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return jobs.Permanent(err)
		}
		return err
	}
	if rec.Status == StatusSent {
		// Idempotent: a previous attempt delivered the email before the job lease expired.
		return nil
	}

	msg := Message{
		Kind:          rec.Kind,
		From:          rec.From,
		To:            rec.To,
		ReplyTo:       rec.ReplyTo,
		Subject:       rec.Subject,
		Text:          rec.BodyText,
		HTML:          rec.BodyHTML,
		FallbackLinks: rec.FallbackLinks,
	}
	if msg.From.IsZero() {
		msg.From = o.defaultFrom
	}

	if len(rec.Attachments) > 0 {
		atts, fellBack, err := o.loadAttachments(ctx, rec.Attachments, msg.FallbackLinks)
		if err != nil {
			return o.recordFailure(ctx, rec.ID, job, err)
		}
		if fellBack {
			msg.Text, msg.HTML = applyFallbackLinks(msg.Text, msg.HTML, msg.FallbackLinks)
		} else {
			msg.Attachments = atts
		}
	}

	if err := o.transport.Send(ctx, msg); err != nil {
		return o.recordFailure(ctx, rec.ID, job, err)
	}

	now := store.Now()
	if _, err := o.db.ExecContext(ctx,
		`UPDATE mail_outbox SET status = ?, attempts = ?, last_error = NULL, sent_at = ? WHERE id = ?`,
		string(StatusSent), max(job.Attempt, rec.Attempts+1), now, rec.ID,
	); err != nil {
		return fmt.Errorf("mail: recording sent status for %s: %w", rec.ID, err)
	}
	return nil
}

func (o *Outbox) loadAttachments(ctx context.Context, refs []BlobAttachment, fallbackLinks []Link) ([]Attachment, bool, error) {
	if o.blobs == nil {
		return nil, false, jobs.Permanent(errors.New("mail: blob store is not configured for attachments"))
	}
	reg := store.BlobRegistry{DB: o.db}

	type resolvedRef struct {
		key         string
		sha256      string
		filename    string
		contentType string
		size        int64
	}

	resolved := make([]resolvedRef, len(refs))
	var estimatedTotal int64
	for i, ref := range refs {
		sha := ref.SHA256
		size := ref.Size
		if sha == "" || size <= 0 {
			brec, err := reg.Get(ctx, ref.BlobKey)
			if err != nil {
				if errors.Is(err, store.ErrNotFound) {
					return nil, false, jobs.Permanent(fmt.Errorf("mail: attachment blob %s: %w", ref.BlobKey, store.ErrNotFound))
				}
				return nil, false, fmt.Errorf("mail: looking up attachment blob %s: %w", ref.BlobKey, err)
			}
			if sha == "" {
				sha = brec.SHA256
			}
			if size <= 0 {
				size = brec.Size
			}
		}
		estimatedTotal += size
		resolved[i] = resolvedRef{
			key:         ref.BlobKey,
			sha256:      sha,
			filename:    ref.Filename,
			contentType: ref.ContentType,
			size:        size,
		}
	}

	if estimatedTotal > o.maxAttachmentBytes {
		if len(fallbackLinks) == 0 {
			return nil, false, fmt.Errorf("%w: %d bytes exceeds limit of %d bytes", ErrAttachmentTooLarge, estimatedTotal, o.maxAttachmentBytes)
		}
		return nil, true, nil
	}

	atts := make([]Attachment, 0, len(resolved))
	var actualTotal int64
	for _, r := range resolved {
		data, err := blob.ReadAll(ctx, o.blobs, r.key, r.sha256)
		if err != nil {
			// Integrity mismatch or missing blob must fail permanently (never silent fallback).
			if errors.Is(err, blob.ErrIntegrity) || errors.Is(err, blob.ErrNotFound) {
				return nil, false, jobs.Permanent(fmt.Errorf("mail: reading attachment %s: %w", r.key, err))
			}
			return nil, false, fmt.Errorf("mail: reading attachment %s: %w", r.key, err)
		}
		actualTotal += int64(len(data))
		if actualTotal > o.maxAttachmentBytes {
			if len(fallbackLinks) == 0 {
				return nil, false, fmt.Errorf("%w: %d bytes exceeds limit of %d bytes", ErrAttachmentTooLarge, actualTotal, o.maxAttachmentBytes)
			}
			return nil, true, nil
		}
		atts = append(atts, Attachment{
			Filename:    r.filename,
			ContentType: r.contentType,
			Data:        data,
		})
	}
	return atts, false, nil
}

func (o *Outbox) recordFailure(ctx context.Context, outboxID string, job jobs.Job, sendErr error) error {
	perm := isPermanentSendError(sendErr)
	isFinal := perm || (job.MaxAttempts > 0 && job.Attempt >= job.MaxAttempts)
	status := StatusQueued
	if isFinal {
		status = StatusFailed
	}

	errMsg := sanitizeOutboxError(sendErr)
	attempts := job.Attempt
	if attempts < 1 {
		attempts = 1
	}

	if _, dbErr := o.db.ExecContext(ctx,
		`UPDATE mail_outbox SET status = ?, attempts = ?, last_error = ? WHERE id = ?`,
		string(status), attempts, errMsg, outboxID,
	); dbErr != nil {
		o.log.ErrorContext(ctx, "recording outbox failure", "outbox_id", outboxID, "err", dbErr)
	}

	safeErr := errors.New(errMsg)
	if perm {
		return jobs.Permanent(safeErr)
	}
	return safeErr
}

func isPermanentSendError(err error) bool {
	if err == nil {
		return false
	}
	var smtpErr *SMTPError
	if errors.As(err, &smtpErr) {
		return smtpErr.Permanent()
	}
	if errors.Is(err, ErrHeaderInjection) ||
		errors.Is(err, ErrInvalidMessage) ||
		errors.Is(err, ErrAttachmentTooLarge) ||
		errors.Is(err, ErrAuthRequiresTLS) ||
		errors.Is(err, blob.ErrIntegrity) ||
		errors.Is(err, blob.ErrNotFound) ||
		errors.Is(err, store.ErrNotFound) {
		return true
	}
	// Check if already wrapped with jobs.Permanent via Unwrap chain.
	for u := err; u != nil; u = errors.Unwrap(u) {
		if fmt.Sprintf("%T", u) == "jobs.permanentError" {
			return true
		}
	}
	return false
}

func sanitizeOutboxError(err error) string {
	var smtpErr *SMTPError
	if errors.As(err, &smtpErr) {
		return smtpErr.Error()
	}
	return sanitizeErrorText(err.Error(), 500)
}
