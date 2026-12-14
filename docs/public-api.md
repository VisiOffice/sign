# Public API (`/v1`)

The public API is the previous VisiSign's `/v1` API, served by `internal/publicapi` on top of the
same services the web app uses. Integrations written against the old reference keep working,
except for the differences listed at the end.

## Authentication

Every `/v1` request needs an API key: `Authorization: Bearer vsk_live_…`. An organisation admin
creates keys in Settings → API keys (`/api/api-keys`, a signed-in session only: a key cannot
create keys). A key acts as an admin of its organisation and sees only that organisation's
records. Keys imported from the previous VisiSign still work.

A missing, unknown, expired or revoked key gets:

```http
HTTP/1.1 401 Unauthorized
WWW-Authenticate: Bearer

{"error":{"type":"unauthorized","message":"Invalid or missing API key."}}
```

## Errors

Every error has the shape `{"error":{"type":…,"message":…}}`; validation errors add `details`.

| Status | `type`             | When                                                   |
|--------|--------------------|--------------------------------------------------------|
| 400    | `invalid_request`  | The body or a query parameter cannot be read            |
| 401    | `unauthorized`     | No valid API key                                        |
| 404    | `not_found`        | No such record in the key's organisation                |
| 409    | `conflict`         | A signing URL asked for before the signer's turn        |
| 413    | `invalid_request`  | The uploaded file is too large (25 MB)                  |
| 422    | `validation_error` | The request is understood but not allowed (`details`)   |
| 500    | `internal_error`   | Something failed on the server                          |

## Endpoints

| Method | Path                                                                 |
|--------|----------------------------------------------------------------------|
| GET    | `/v1/signature_requests?page=&per_page=`                             |
| POST   | `/v1/signature_requests`                                             |
| POST   | `/v1/signature_requests/send_with_template`                          |
| GET    | `/v1/signature_requests/{id}`                                        |
| POST   | `/v1/signature_requests/{id}/correct`                                |
| POST   | `/v1/signature_requests/{id}/cancel`                                 |
| POST   | `/v1/signature_requests/{id}/remind` (`{"email_address": …}`)        |
| GET    | `/v1/signature_requests/{id}/files` (the signed PDF)                 |
| GET    | `/v1/signature_requests/{id}/signers/{signer_id}/signing_url` (new)  |
| GET    | `/v1/templates?page=&per_page=`                                      |
| GET    | `/v1/templates/{id}`                                                 |
| GET    | `/v1/webhooks`                                                       |
| POST   | `/v1/webhooks` (`{"url": …, "events": […]}`)                         |
| GET    | `/v1/webhooks/{id}`                                                  |
| PATCH  | `/v1/webhooks/{id}` (`url`, `events`, `enabled`)                     |
| DELETE | `/v1/webhooks/{id}`                                                  |
| POST   | `/v1/webhooks/{id}/test`                                             |

Lists are paged with `page` (from 1) and `per_page` (default 20, at most 100) and return
`pagination: {page, per_page, total_pages, total_count}`.

A signature request is created from a PDF (multipart `file` plus a `data` JSON part) or from
markdown (`content`, with `{{signature:Role}}`-style field tokens and `{{pagebreak}}`). Fields are
placed in PDF points from the top left of the page (`page`, `x`, `y`, `width`, `height`,
`signer_index`); a signer without a signature field gets one on the last page. A field's
`mapping_key` (`[a-z0-9_]{1,64}`) names its value in `form_data` once the request is completed.
`import_fields: true` turns the PDF's form fields into fields; `test_mode: true` stamps every page
"TEST DOCUMENT - NON-BINDING". `metadata` (a JSON object, at most 16 KB) is returned on every
read and in webhooks.

## CC recipients

Create and `send_with_template` accept `cc_email_addresses`, an array of email strings.
Create, get and list responses return those addresses in the same field. Use the draft editor
to give a CC recipient a display name. For an address supplied through v1, the address also
serves as its display name.

CC recipients appear on the completion certificate. They receive the signed PDF and certificate
with the same attachment limits and recipient-specific download links as signers. Set
`"notify_cc": true` on send to email them a notice when signing starts. CC recipients never
receive signing links.

## Correcting a sent request

Call `POST /v1/signature_requests/{id}/correct` with the properties you want to change.
For example, this changes an unsigned signer's email and adds a CC recipient in one operation.

```json
{
  "signer": {"id": "sig_…", "email": "buyer@example.com"},
  "cc_email_addresses": ["records@example.com"]
}
```

A correction can change one unsigned signer's `name` or `email`, edit the envelope `message`,
set or extend `expires_at` (RFC 3339), and append CC addresses. Each correction requires the
request to be active and the API key to act for its sender. Success returns the updated
`signature_request`. If any change fails, the whole correction rolls back.

Changing an email immediately revokes the previous signing link and sessions. The new
recipient supplies their own consent and field values. They receive a fresh invitation when
it is their turn, including when the original recipient used URL delivery. Extending the
envelope deadline preserves the expiry of already issued links. Use a reminder to deliver
a fresh link when needed.

Each correction adds an `envelope.corrected` event to the audit trail. Document contents,
field placements and completed signatures are sealed after sending. Void and resend to
change the document or its fields.

## Delivering signing links

Each signer has a `delivery`:

- `"email"` (the default): VisiSign emails the signer their link when it is their turn, and
  reminders on request. The API never returns their link.
- `"url"`: you deliver the link. The response that creates the request carries `signing_url`
  (to open in a browser) and `embed_url` (to put in an iframe, see below) for each URL signer
  whose turn it is. They are not shown on any later read.

The rule: **an email link and a returned URL are never both live for one signer.** Issuing a URL
revokes the signer's previous link, emailed or not, and marks the signer as having a link for
this turn, so no invitation email follows. Asking again revokes the previous URL.

Whose turn it is:

- `signing_order: "everyone"`: every signer, from the moment the request is sent. Each URL signer
  gets their link in the create response.
- `signing_order: "one_at_a_time"`: signers in `order`. Only the first signer's link is in the
  create response. For a later signer, call
  `GET /v1/signature_requests/{id}/signers/{signer_id}/signing_url` once the previous signer has
  signed (watch for `signature_request.signed`); before their turn it answers `409 conflict`.

```json
{"signing_url": "https://sign.example.com/sign/…",
 "embed_url":   "https://sign.example.com/embed/sign/…",
 "expires_at":  "2027-01-13T09:00:00Z"}
```

The same call works for any signer whose turn it is, including an email signer (whose emailed
link then stops working), and is how to get a fresh link when one has expired or was lost. It is
`409` once the request is completed, cancelled or expired.

Known gap: VisiSign still emails an invitation to a later `one_at_a_time` signer when their turn
comes, even if they were created with `delivery: "url"`. Calling `signing_url` for them revokes
that email's link.

A reminder (`/remind`) emails the signer a fresh link, which revokes any URL issued to them.

## Embedded signing

`embed_url` is `/embed/sign/{token}`. It opens the signing page in an iframe on any https page:
it is served with `frame-ancestors 'self' https:` and a session cookie that is `Partitioned` and
`SameSite=None`, so it works as a third-party frame. The token leaves the frame's address as soon
as the page loads; an invalid or revoked token shows the "link not valid" page. The signing page
cannot reach anything but the signing API and its own assets.

## Webhooks

Organisation owners and admins can manage the same endpoints in **Settings → Webhooks**.
Choose **Add webhook**, enter a public HTTPS URL, select the signature request events,
and copy the signing secret. **All events** includes future event types. You can change
subscriptions, disable or enable an endpoint, queue a test, or delete the endpoint and
its delivery history.

**Recent deliveries** shows the latest 20 events for an endpoint, newest first. Each row
shows its status, attempt count, latest HTTP response code and time of the latest attempt
(or the event time while queued). A dash in the HTTP column means no response was recorded
for the latest attempt. Use **Refresh deliveries** to check a queued test.

The app uses the session routes `GET` and `POST /api/webhooks`, `GET`, `PATCH` and
`DELETE /api/webhooks/{id}`, and `POST /api/webhooks/{id}/test`. List responses include
`event_types` for the subscription options. Endpoint detail includes `deliveries`.
Writes use the same browser origin check as API key settings.

An endpoint receives `signature_request.sent`, `.viewed`, `.signed`, `.declined`, `.completed`,
`.cancelled` and `.expired` for its organisation's requests, or only the `events` it lists. Each
delivery is a POST with

- `User-Agent: VisiSign-Webhooks/1.0`
- `X-VisiSign-Event`, `X-VisiSign-Delivery` (the same across retries of one delivery)
- `X-VisiSign-Signature: t=<unix>,v1=<hex HMAC-SHA256 of "<t>.<body>" with the endpoint secret>`

and the body
`{"event":{"id","type","created_at","timestamp"},"signature_request":{…as GET returns it…}}`.
The secret (`whsec_…`) is shown once, when the endpoint is created. A non-2xx answer is retried
with backoff; after ten failures in a row the endpoint is disabled, and `PATCH {"enabled": true}`
turns it back on. `completed` is sent once the signed PDF and certificate are stored. See
`internal/webhook/README.md` for verifying the signature.

## Differences from the previous VisiSign

- **Signing links.** Signers are emailed unless created with `delivery: "url"`; the old API
  emailed every signer and also returned `signing_url`/`embed_url` for all of them. The new
  `signing_url` endpoint replaces the old links of later sequential signers. `/sign/invite/…`
  and the `202` "not your turn yet" page are gone.
- **Webhook endpoints** can be managed with an API key or an administrator session.
  `/v1/api_keys` is not served: keys are managed in the app. Key scopes are gone; a key can do
  everything its organisation's admin can through `/v1`.
- **Templates.** Role and field IDs are strings. Each field has an optional `mapping_key`
  (returned as `null` when unset). In `send_with_template`, a matching entry in `custom_fields`
  overrides the field's default for that request. Values follow the field's usual default-value
  rules. Unknown keys are ignored. Sending requires at least one role and production mode.
- **Limits.** The hosted service's hourly and per-recipient send limits, the new-account limit and
  the verified-sender check are not part of the open-source API. Reminders have no per-signer
  cooldown.
- **Orders.** A signer's `order` is 0-based in responses, as before; sequential orders given on
  create are renumbered without gaps. `phone_number` is accepted and ignored.
- **`files`** answers with the PDF itself (no redirect), `404` until the request is completed.
- **Webhook payloads** add `event.timestamp` (the same instant as `event.created_at`). A test
  delivery has type `test`.
- `/v1/ping` is gone.
