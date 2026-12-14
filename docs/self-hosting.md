# Self-hosting VisiSign

VisiSign is one binary. It serves the web app, the API and the signing pages, runs its own
background jobs, and keeps its data in SQLite (default) or Postgres plus a file store (a
directory, or an S3-compatible bucket). There is nothing else to run.

## 1. Run it

### Binary

```sh
cd web && pnpm install && pnpm build && cd ..   # the web app is embedded at build time
go build -o visisign ./cmd/visisign
./visisign serve                                # http://localhost:8080, health at /up
```

With no settings file, VisiSign uses `./data/visisign.db` (SQLite) and `./data/files` (disk
storage) relative to the working directory, listens on `:8080` and expects to be reached at
`http://localhost:8080`.

Other commands: `visisign migrate` (apply migrations and exit), `visisign user create|reset|list`
(manage built-in accounts, see below), `visisign version`.

### Docker

The image is built `FROM scratch`: one static binary (with the web app embedded) and the CA
certificates. The build compiles the web app itself in a Node stage, so you need only Docker:

```sh
docker build -t visisign --build-arg VERSION=$(git describe --tags --always) .
docker run -d --name visisign -p 8080:8080 \
  -v visisign-data:/data \
  -e VISISIGN_BASE_URL=https://sign.example.com \
  -e VISISIGN_DATABASE_URL=sqlite:///data/visisign.db \
  -e VISISIGN_STORAGE_PATH=/data/files \
  visisign
```

The container runs as an unprivileged user (65532) and keeps everything under the `/data`
volume (the defaults already put the database at `/data/visisign.db` and files in `/data/files`,
so the two variables above only make that explicit). Get the setup link with
`docker exec visisign /visisign setup-link` (see below). To try it on your own machine, use
`-e VISISIGN_BASE_URL=http://localhost:8080` and open that address. Mount a settings file with
`-v ./visisign.toml:/visisign.toml:ro` (the working directory is `/`), or pass `--config` after
the image name: `visisign serve --config /etc/visisign.toml`.

### Behind a reverse proxy

Put VisiSign behind a TLS-terminating proxy (Caddy, nginx, Traefik, a load balancer) and set
`base_url` to the public `https://` address. VisiSign needs a host name, not an IP address, for
passkeys, and https everywhere except `http://localhost` and `http://127.0.0.1`: with any other
`http://` base_url VisiSign refuses to start (session and signer cookies are `Secure`). The
base_url is an origin only; a path such as `https://example.com/visisign` is refused, because
VisiSign serves from the root of its host.

By default the client IP (used in rate limits, sessions and the audit trail) is the proxy's
address. To use the `X-Forwarded-For` header your proxy sets, list the proxy's addresses:

```toml
[server]
trusted_proxies = ["10.0.0.0/8", "fd00::/8"]   # CIDRs or single IPs
```

Only requests that arrive from those addresses have the header read, right to left, skipping
your own proxies. Never list addresses the public can reach directly.

Every response carries `X-Content-Type-Options`, `X-Frame-Options: DENY`, a
`Content-Security-Policy` and a `Referrer-Policy` (`no-referrer` on signing and sign-in pages).
Your proxy does not need to add them. Request bodies are capped (2 MiB, or 32 MiB for document
uploads); if your proxy has a lower limit, raise it to at least 32 MiB.

## 2. Settings

Settings come from built-in defaults, then a TOML file, then environment variables. The file is
`./visisign.toml`, or the path in `--config` or `VISISIGN_CONFIG` (which must then exist). Copy
[`visisign.example.toml`](../visisign.example.toml) to start.

Every key is also an environment variable: `VISISIGN_` plus the key in upper case with dots as
underscores. `storage.backend` is `VISISIGN_STORAGE_BACKEND`; `auth.oidc.client_secret` is
`VISISIGN_AUTH_OIDC_CLIENT_SECRET`. Lists are comma separated. The environment wins over the file,
which is the easy way to keep secrets out of it.

VisiSign checks every setting at startup and refuses to start, listing all the problems, if any
is wrong. Secrets are never logged: the startup line prints every setting with them redacted.

## 3. First run: the setup link

On a fresh install, run this command on the server with the same settings as the running instance.

```sh
visisign setup-link
# In the container from section 1
docker exec visisign /visisign setup-link
```

The command prints the one-time URL to your terminal. Open it, enter your name, email and
organisation name, and add a passkey when prompted. The URL expires after 24 hours. Running the
command again replaces it. Restarting the server preserves the current link. When upgrading
from a version that logged setup links, run the command to replace any pending bootstrap URL.

Owners and admins invite people from **Settings → Members**. Only owners can invite another
admin. With mail configured, VisiSign emails the invitation. Without mail, the inviter gets a
link to pass on. A new account created with a manually shared link has an unverified address.
Add a passkey before signing out of that account.
If you already have an account, sign in and reopen the invitation to confirm.

Locked out? On the server:

```sh
visisign user list
visisign user reset --email you@example.com   # revokes sessions and passkeys, prints a sign-in link
visisign user create --email new@example.com --name "New Admin" --org "Example Ltd"
```

## 4. Mail (SMTP)

Without `mail.smtp_host` VisiSign does not send email: each message is logged (recipient and
subject only, never the body or its links), emailed sign-in links are turned off, and invite
links are shown to the admin instead. Signing requests need mail, so configure it before you
send documents to anyone. (Without mail, the API can still hand you a signer's link:
`POST /api/envelopes/{id}/signers/{signer_id}/link`. A new link replaces the signer's previous
one, including an emailed link not yet used.)

Every email goes through an outbox in the database and is delivered by the job queue, with
retries. Bodies of sent mail are deleted after 30 days; a daily job does this.

```toml
[mail]
from = "VisiSign <sign@example.com>"
smtp_host = "smtp.example.com"
smtp_port = 587          # STARTTLS; 465 for implicit TLS
smtp_user = "visisign"
# smtp_password: set VISISIGN_MAIL_SMTP_PASSWORD instead of writing it here
```

TLS is required for every host except localhost.

### Amazon SES

Verify the sending domain (or address) in SES, create SMTP credentials (SES → SMTP settings →
Create SMTP credentials; these are not your IAM access keys), then:

```toml
[mail]
from = "VisiSign <sign@example.com>"   # a verified identity
smtp_host = "email-smtp.us-east-1.amazonaws.com"   # your SES region
smtp_port = 587
smtp_user = "AKIA…"                    # the SMTP user name
```

```sh
export VISISIGN_MAIL_SMTP_PASSWORD='…'   # the SMTP password
```

A new SES account is in the sandbox and only delivers to verified addresses; request production
access before sending to signers. Set up SPF, DKIM and DMARC for the sending domain.

## 5. File storage

Documents, signed PDFs and certificates are stored with their SHA-256, which is checked on every
read. Finished files are write-once. With sealing enabled, the signed PDF and its completion
certificate each receive a PAdES seal at the configured level.

### Disk (default)

```toml
[storage]
backend = "disk"
path = "/data/files"
```

Disk storage makes locked files read-only on the filesystem. Leave `storage.lock` unset.

### S3-compatible (AWS S3, Cloudflare R2, Backblaze B2, MinIO)

```toml
[storage]
backend = "s3"
bucket = "visisign"
region = "us-east-1"
# endpoint = "https://<account>.r2.cloudflarestorage.com"   # leave unset for AWS
# path_style = true                                         # MinIO and most self-hosted S3
lock = "object-lock"         # required for S3, including upgrades
lock_mode = "governance"     # or "compliance"
lock_retention = "87600h"    # 10 years
```

```sh
export VISISIGN_STORAGE_ACCESS_KEY_ID='…'
export VISISIGN_STORAGE_SECRET_ACCESS_KEY='…'
```

When upgrading an existing S3 installation, set `storage.lock` or
`VISISIGN_STORAGE_LOCK` before restarting. A missing setting or failed protection check
stops startup before VisiSign serves `/up`.

| `storage.lock` | Required bucket setup and startup behavior |
| --- | --- |
| `object-lock` | Enable S3 Object Lock on the bucket. Grant VisiSign permission to read the lock configuration and set object retention. Startup requires an enabled response from `GetObjectLockConfiguration`. When locking a file, VisiSign applies `lock_mode` and `lock_retention` with `PutObjectRetention`. |
| `bucket-rules` | Configure retention in Cloudflare R2. Startup tests retention under each required prefix. Cloudflare enforces the rule on matching uploads. |
| `none` | Explicitly opt out of provider retention checks and per-object retention. VisiSign still uses write-once keys, checks file hashes on read, and refuses application-level deletes of locked files. |

**Cloudflare R2.** Set `lock = "bucket-rules"`. In the bucket's **Settings → Bucket lock rules**,
configure the required retention period for the entire `finished/` prefix. This covers signed
PDFs, certificates, timestamp renewals, and the reserved `finished/_lock-canary/` prefix.
Also cover `documents/` for originals and `imports/` for imported evidence, or use a bucket-wide rule.
R2 supports ordinary `PutObject` uploads. Its S3 compatibility table marks
`GetObjectLockConfiguration` and the `PutObject` Object Lock headers as unsupported and omits
`PutObjectRetention` from the supported operations. [R2 S3 API compatibility](https://developers.cloudflare.com/r2/api/s3/api/)

On startup VisiSign writes one byte to `_lock-canary/probe` under each of `finished/`,
`documents/`, and `imports/`. For each successful write, it
attempts to delete that key. On later starts the same write tests overwrite protection and keeps
the storage cost at one byte per prefix. Only R2's HTTP 409 `ObjectLockedByBucketPolicy` confirms protection.
A successful deletion, generic permission denial, or other inconclusive result stops startup.
The check establishes enforcement on those three keys at startup. Verify prefix coverage and retention
duration in Cloudflare, including after rule changes. [R2 bucket locks](https://developers.cloudflare.com/r2/buckets/bucket-locks/)

### Copies in the sender’s VisiOffice Drive

Drive export is off by default. To enable it, set `drive.enabled = true`, set `drive.url` to
the Drive API base URL, and supply a client with the files capability through
`VISISIGN_DRIVE_CLIENT_ID` and `VISISIGN_DRIVE_CLIENT_SECRET`. Use HTTPS (HTTP is allowed
on localhost). Set `auth.oidc.issuer` to the provider whose subjects Drive recognizes.

The export job picks up completed envelopes, including existing ones. It copies the signed PDF
and completion certificate into `drive.folder` (default `VisiSign`) as locked files. VisiSign
keeps the evidence in its own write-once storage. A sender without a matching identity or Drive
account is skipped. A path conflict leaves the existing file intact and marks the export failed.

## 6. Database

SQLite is the default and suits most installs: `database_url = "sqlite:///data/visisign.db"`
(three slashes for an absolute path). It runs one job worker.

For larger installs or several instances behind a load balancer, use Postgres:

```sh
export VISISIGN_DATABASE_URL='postgres://visisign:…@db.internal:5432/visisign?sslmode=require'
```

`jobs.workers` sets the number of concurrent job workers per instance on Postgres.

A daily job removes expired completion download grants and finished webhook deliveries with
their attempt history. Set `webhooks.retention` to a positive duration such as `"720h"` (the
30-day default). Both the event and its latest attempt must be older than the retention period.
Pending deliveries keep their full attempt history.

## 7. Single sign-on (OIDC)

Any OpenID Connect provider works (Keycloak, Authentik, Google Workspace, Microsoft Entra ID,
Okta, Visi Accounts…). Register VisiSign as its own confidential client at the provider.
Use your public `base_url` for both registration URLs.

| Provider setting | Value |
| --- | --- |
| Redirect URI | `{base_url}/auth/oidc/callback` |
| Back-channel logout URI (when supported) | `{base_url}/auth/oidc/backchannel-logout` |

Supply the client secret through the `VISISIGN_AUTH_OIDC_CLIENT_SECRET` environment variable.
Set the issuer and the registered client ID in `visisign.toml`. The hosted VisiSign service uses
`https://accounts.visioffice.app` as its issuer.

```toml
[auth]
builtin = true              # keep built-in accounts too, or false for SSO only

[auth.oidc]
issuer = "https://id.example.com/realms/main"
client_id = "visisign"
allowed_domains = ["example.com"]   # optional
new_users = "invite"                # or "open": anyone the provider admits gets their own organisation
name = "Example SSO"                # the sign-in button's label
```

VisiSign uses the code flow with PKCE, a nonce and state, and checks the ID token against the
provider's keys. Users are identified by the provider's issuer and subject, never by email alone.
With `new_users = "invite"`, someone the provider admits for the first time gets in only with a
pending invite to the same verified email.

When OIDC is configured, `GET /api/auth/options` returns the `backchannel_logout_uri` to
register. The provider must be able to POST to that address. VisiSign accepts signed logout
tokens with the type `logout+jwt` or `application/logout+jwt`. It rejects replays until
the token expires. Tokens without `exp` expire 24 hours after `iat`. A logout token with a
`sid` ends sessions created with that provider session ID. A subject-only token ends all
OIDC sessions for that issuer and subject. Built-in sign-ins keep their own session lifetimes.
Provider logout applies to sessions created after upgrading to migration 0012. Earlier
sessions expire normally and can still be ended by signing out of VisiSign.

With `builtin = false`, the setup link creates the organisation and an owner invite for the email
you enter; the first SSO sign-in with that verified email becomes the owner.

## 8. Backups

Back up two things, together:

1. **The database.** SQLite: copy it while the server runs with
   `sqlite3 /data/visisign.db ".backup '/backup/visisign.db'"` (a plain file copy of a running
   database can be torn; copy `visisign.db`, `-wal` and `-shm` only when stopped). Postgres:
   `pg_dump`.
2. **The files.** Disk: copy `storage.path` (for example with `rsync` or restic). S3: enable
   bucket versioning or replication, or sync the bucket elsewhere.

Take the database backup first and the files second: every file the database refers to is then
in the file backup. Restore both from the same backup run. Keep backups as private as the
documents: they hold every signed document and the audit trail.

## 9. Upgrades

Replace the binary (or pull the new image) and restart. Database migrations are applied
automatically at startup, in order, each in a transaction; `visisign migrate` applies them
without starting the server. Back up before upgrading: migrations only go forward, so going back
to an older version means restoring the backup taken before the upgrade.

On shutdown (SIGTERM or Ctrl-C) VisiSign stops taking requests and lets running requests and jobs
finish for up to 30 seconds. Jobs interrupted by a crash are picked up again after restart.

## Health

`GET /up` answers `{"status":"ok","version":"…"}` with status 200 once the server is serving.
Use it for container and load-balancer health checks.

## Long-term validation

VisiSign can renew the archive timestamp on a completed PAdES B-LTA document.
For a B-LT document, the first renewal uses the signature timestamp and adds
its first document timestamp. Enable renewal with a configured `seal.tsa_url`
and the following settings.

```toml
[ltv]
enabled = true
renewal_window = "8760h"  # 365 days before timestamp certificate expiry
imprint_hash = "sha256"   # sha256, sha384 or sha512
```

The daily `ltv.renew_tick` checks the earliest certificate expiry in the latest
timestamp's verified chain. Increasing `imprint_hash` also makes documents with
weaker timestamp imprints due at the next tick. Keep the old and new TSA roots
trusted during rotation. Renewal uses the system trust store and self-signed
CAs in the configured seal certificate chain. It needs access to the TSA and
the OCSP and CRL endpoints advertised by those certificates.

Each renewal appends fresh validation evidence and an RFC 3161 document
timestamp that covers the preceding PDF and the new evidence. It writes a new
locked blob and records the predecessor, SHA-256, TSA certificate fingerprint
and renewal date. An `envelope.timestamp_renewed` audit event binds the two
file hashes. The ordinary signed-PDF download continues to serve the file
identified by the completion certificate.

Failed renewals retry independently. If the TSA keeps issuing with the same
near-expiry certificate after a renewal, the worker checks again daily for a
rotation. A missed expiry is reported as a failed job. A new timestamp issued
after expiry cannot establish that the old evidence was still valid before
that expiry. Include archive blobs and the database in backups.

For server integration, construct `ltv.New(db, backend, cfg)` with the raw blob
backend, call `Register(q)` before starting the queue, and call `Start(ctx)` to
seed the daily job. Both calls are idle unless renewal is enabled and a TSA is
configured. `Latest(ctx, actor, envelopeID)` returns the latest renewed version
in the caller's organisation. Its `Bytes(ctx)` method verifies the stored hash.
