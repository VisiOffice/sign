# Architecture

Status: pre-alpha. This describes the target; sections are built phase by phase.

## Shape

```
     sign.visioffice.app (hosted)            visisign.example.com (self-hosted)
                │                                        │
                └──────────────── reverse proxy ─────────┘
                                   │
     ┌─────────────────────────────┴──────────────────────────────┐
     │ visisign (one static Go binary, FROM scratch image)         │
     │  web app (embedded SPA)        /sign/:token signing pages   │
     │  /api/*   /v1/* public API     /mcp + OAuth (later)         │
     │  auth: built-in accounts | any OIDC provider                │
     │  jobs: mail outbox, reminders, expiry, finalize             │
     │  pdfsign: stamp, certificate, PAdES seal                    │
     └──────┬───────────────────┬─────────────────────┬────────────┘
            │                   │                     │
     SQLite | Postgres    disk | S3 | Drive        SMTP
```

- **One binary.** Self-hosters run one container. The web app is built with Vite and embedded.
- **Database:** SQLite by default (pure Go driver, so the binary stays static), Postgres for larger
  installs and the hosted copy. Numbered SQL migrations, embedded, applied at startup.
- **Jobs** run in-process from a database-backed queue. No Redis.

## Sign-in

- **Built-in accounts (default).** The operator runs `visisign setup-link` to get a one-time URL
  for creating the first admin. Sign-in by passkey, or by emailed link when mail is configured; an
  optional password. Admins invite users. `visisign user` subcommands recover locked-out admins.
- **Any OIDC provider.** Issuer URL, client id, client secret. Code flow with PKCE S256, nonce and
  state; ID token checked against the provider's JWKS. Optional allowed email domains.
- Both can be on at once. Users are keyed by (issuer, subject).
- The hosted copy is the OIDC mode pointed at Visi Accounts (`https://accounts.visioffice.app`).
  Sessions have their own idle and absolute limits because providers may not offer refresh or
  central sign-out.

## Signers without an account

- Each signer gets a 256-bit random token by email; only its SHA-256 is stored. Default expiry 14 days;
  revoked on void, correction, re-issue or completion.
- The first visit exchanges the token for a short-lived signer session cookie and redirects to a URL
  without the token. Signing pages send `Referrer-Policy: no-referrer`.
- Optional second factor: an access code from the sender, or a one-time code by email.
- Every action re-checks that the envelope is active, unexpired, verified and that it is this
  signer's turn. Document reads and signer mutations also check the envelope and signer IDs
  displayed by the requesting page against the session cookie. The consent text shown is stored per signer and hashed into the audit chain.

## Files

`internal/blob` is one interface with three backends:

| Backend | Use |
|---|---|
| disk | self-host default |
| S3-compatible | self-host option (R2, B2, MinIO, AWS) |
| Drive (VisiOffice) | hosted default: documents live in the user's Drive |

Whatever the backend, VisiSign records each file's SHA-256 and checks it on read, and finished files
must be stored write-once (a lock on Drive, Object Lock or write-once keys on S3, read-only on disk).

The web app creates a template with a multipart `POST /api/templates` containing a PDF in
`file` (up to 25 MiB) and a template `name`. The document version and template are recorded
together, without creating an envelope. JSON callers can also pass `envelope_id` and `name`
to save a draft's roles and fields. Both paths pin the version used by the template preview
and by every envelope created from it.

## Evidence

- **Stamping** preserves the exact bytes of the pinned PDF version and appends field values
  as one incremental revision. Placement follows the page as displayed (CropBox, /Rotate).
- If a PDF needs repair, the upload transaction records both SHA-256 digests and the repair
  actions in a `document.repaired` organisation event. Each envelope that pins the version
  includes a repair note in its first hash-chained event. Its completion certificate shows the
  upload and repaired digests and a short description of the actions.
- **Completion certificate:** every signer, consent, hash and the full audit trail, over as many
  pages as needed. The consent time comes from the session that committed the signature.
- **Audit trail:** the certificate records the hash-chain head immediately before publication.
  The finalization event then appends the SHA-256 of both published files to the trail.
- **Seal (optional):** Finalization verifies each signer's field digest before stamping. When
  configured, it seals the signed document, prints its SHA-256 on the completion certificate,
  and seals the certificate with the same key and PAdES level. Both exact PDFs are staged before
  publication. Timestamped levels use an RFC 3161 authority. A seal failure stops publication.

## Hosted-only features

Off by default; each has a setting: organisations and plan from the suite (`suite.*`), Stripe billing,
send limits, SMS, AI field detection, virus scanning, signup captcha, and Drive storage.

## Public API

`/v1` (API keys, `Bearer vsk_…`), signature requests and templates, outgoing webhooks signed with
HMAC-SHA256 (`X-VisiSign-Signature: t=<unix>,v1=<hex>`). Breaking changes go to a new version.
`internal/publicapi` only translates: every rule is in the envelope, templates, signing and
finalize services it calls. Webhooks are `internal/webhook`, fed from the audit trail and
finalize's completion outbox. Endpoints, signing-URL delivery and the differences from the
previous VisiSign's API are in [public-api.md](public-api.md).
