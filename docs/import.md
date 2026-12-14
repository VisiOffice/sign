# Importing signing history

VisiSign reads a neutral export from a directory or a gzip-compressed tar archive. The import preserves the historical PDFs byte for byte. Every imported envelope starts a new audit chain at the time of import. The original completion certificate continues to describe the source system's evidence.

## Running the import

Use the destination install's configuration and blob backend. Initialise the install and its administrator as usual. Apply migration 0017 before previewing or importing.

```sh
visisign migrate --config visisign.toml
visisign import --config visisign.toml --from ./export --dry-run
visisign import --config visisign.toml --from ./export
```

Both commands accept `--from ./export.tar.gz`. To attach a source organisation to an existing destination organisation, supply `--org-map OLD_ID=DESTINATION_ID` once per mapping. Otherwise the importer creates the organisation using its exported name and slug. A slug collision requires an explicit mapping or a free export slug. Each source organisation in an export needs its own destination. Use the same mappings and trust settings for the preview and import.

The JSON report counts planned records by kind, committed records, and skipped mappings. `unfinished_voided` counts envelopes converted during the import. `org_map` counts newly recorded aliases for existing organisations. Dry-run validates the export and checks destination conflicts without uploading objects, enqueuing mail or modifying destination rows. Errors identify streams, line numbers or record IDs. Invalid input stops the import before it opens the destination.

The importer snapshots input in a private directory under the OS temporary directory. Allow space for the uncompressed export. PDFs stream to disk. Record data, the import plan and the destination legacy-ID index must fit in memory. One organisation commits at a time in the order of `organizations.jsonl`. Files upload and lock first. Their registry entries, application rows, invitations, legacy mappings and native audit events commit together. After a failure, completed organisations stay committed. The report lists successful uploads from the failed organisation in `unreferenced_blobs`. An upload or SQL commit with an unknown outcome lists the affected keys separately in `unconfirmed_blobs`. Check reported keys against the destination registry before any storage cleanup. Retention settings can make locked objects permanent. Re-run the same command to resume.

A repeated import skips existing records by kind and legacy ID. It preserves changes made on the destination since the first run. This is a one-time migration format. A changed export does not update an already imported envelope, renew an invitation, or rotate a key. Keep the manifest and archive together with your migration record. Its checksums detect corruption relative to the supplied manifest. Obtain the manifest through a trusted channel or verify an independently recorded checksum to establish its origin.

## Accounts and credentials

By default, each user membership produces a seven-day pending invitation carrying the exported role. With SMTP configured, VisiSign queues the ordinary one-time invitation email in the organisation transaction. Start the destination mail worker to deliver it. With SMTP disabled, the invitation can be claimed through OIDC with the same verified email. For a built-in-only install, configure SMTP before import for emailed claims. Initialise an administrator before import so that pending invitations can also be managed through the normal administration flow.

Pass `--trust-emails` only if the source's email verification is authoritative. A verified source user then receives one built-in identity, with issuer `visisign` and a fresh subject equal to its new user ID, shared across its organisations. Unverified users still receive invitations. The importer rejects collisions with an existing built-in email when creating an account. It never attaches a new identity to an existing user by email. New built-in identities need distinct email addresses for email-link sign-in. Pending invitations may share an address across organisations. Two pending invitations for the same address in one organisation are ambiguous and are rejected. Email checks are case-insensitive. Signer contacts are independent of user identities.

The optional `created_by` is a legacy user ID with a membership in that record's organisation. When the creator has an imported account and membership, VisiSign records that account as the creator. For absent or invite-only creators, records requiring attribution use one disabled “Historical import” user per organisation. It has no email, identity or membership. Features that require an active sender, such as self-signing, require an active creator. Store the original actor details in the legacy audit records.

An API key export contains the lowercase hex SHA-256 of **all bytes of the original bearer value**, including `vsk_`, with no trailing newline. Optional `prefix` and `last4` are display-only. Omitted display segments use question marks. The original legacy key (prefix plus 48 hex digits) authenticates against the imported digest, subject to its revocation. Import webhook secrets verbatim as JSON strings so signatures continue to verify. An empty event list subscribes to all supported events. Webhooks require HTTPS, a host, and a URL without user information or fragment. Delivery applies VisiSign's public-address checks.

The archive contains private documents, contact details, audit evidence and live webhook signing secrets. Restrict access throughout export, transfer and staging. Omit passwords, bearer keys, signer links, session cookies and passkeys, including from opaque audit data. The importer never needs those credentials.

## Writing visisign-export/1

Place `manifest.json`, all seven `.jsonl` files and PDF payloads at the paths below. A tar archive contains the same root-relative names, optionally prefixed by `./`. Use regular files. Directory entries for the root and `files/` are optional. Symlinks, tar hard links, extra paths, duplicate file entries and traversal components are rejected.

| Path | Contents |
| --- | --- |
| `manifest.json` | One manifest object |
| `organizations.jsonl` | Organisation identity, slug and creation time |
| `users.jsonl` | User identity, name, email verification and memberships |
| `envelopes.jsonl` | Envelope, its source document, signers, placed fields and any finished files |
| `audit.jsonl` | One source event per line, with the owning envelope ID |
| `templates.jsonl` | Template, source document, role definitions and fields |
| `api_keys.jsonl` | Legacy key ID, digest, display metadata and lifecycle times |
| `webhooks.jsonl` | Endpoint ID, URL, event subscriptions, signing secret and creation time |
| `files/<sha256>.pdf` | Exact bytes of each distinct PDF |

1. Write UTF-8 JSON. Place one object on each JSON Lines line, with LF or CRLF. Zero records means a zero-byte stream. Terminating the final line with LF is optional. Use lowercase property names as specified. Omit absent optional properties. Duplicate properties, blank lines, NUL in application record strings and unknown properties outside opaque evidence are errors.
2. Use stable, case-sensitive legacy IDs unique within each entity kind. Keep public IDs such as `sr_…`, `sig_…` and `tmpl_…` intact. Field and template-role IDs are local to the enclosing record. Each user has at least one membership. Each referenced organisation, creator, signer, role and envelope must be present in the export. Timestamps are RFC 3339 with a timezone. Native timestamp columns use UTC.
3. Each envelope or template has one `documents.original` with `file` and `sha256`. Set `documents.page_sizes` in original page order. Dimensions are the displayed CropBox size in PDF points after rotation. The exporter supplies this geometry. PDF bytes are hashed and preserved without parsing, repairing, rendering or resealing them.
4. Field pages start at 1. Rectangle coordinates are fractions of the displayed page, measured from the top left. Width and height must be positive, and the whole rectangle must fit. An envelope field may specify its local signer's legacy ID and a lowercase `mapping_key`. Its `value` is the recorded string. A template field requires a local `role_id` and uses `value` as a default. Signers and template roles take their order from array position. Preserve known signer observation times, IP and user agent. Signer `viewed_at`, `ip` and `user_agent` are recorded as source observations on the import event.
5. For a completed envelope, include both `documents.signed` and `documents.certificate`, each with its own file reference and digest. Omit them on all other records. All source PDFs, finished PDFs, certificates and legacy audit attachments are locked. The source, signed and certificate digests appear in the new import event. The two finished PDFs are also available through the usual finished-file reads.
6. Emit audit entries in their original order within each envelope. `actor` and `event` may contain arbitrary JSON values. Place the source system's unmodified event payload in `event`. The importer builds a JSON array from the original record lines, preserving their number literals and escapes. The first native event, `envelope.imported`, records the source name, export time, legacy envelope ID and status, PDF hashes, signer observations, and the attachment's blob key and SHA-256. An empty history produces the bytes `[]`.
7. Compute lowercase hex SHA-256 over the complete bytes of every stream and PDF. A PDF's filename, manifest digest and record digest must agree. Inventory each payload once. The `files` object excludes the manifest itself. `counts` holds the line count of each of the seven streams, keyed by basename without extension. Write the manifest last with a stable source name and the export time. The total regular-file payload limit is 64 GiB. Keep the manifest at or below 16 MiB and each JSON line below 16 MiB, including its terminator.

| Source envelope status | Destination |
| --- | --- |
| `completed` | Completed with the original evidence and locked finished files |
| `sent` | Voided at import time with reason `imported unfinished` |
| `draft`, `declined`, `voided`, `expired` | Original status and supplied historical times |

Importing creates no signer links, historical signing notifications or native replays of old audit actions. Use a new sending flow for unfinished requests.

For example, the following `audit.jsonl` line retains a source-specific event and its sequence number. The corresponding envelope line would use `"id":"sr_47"`.

```json
{"envelope_id":"sr_47","time":"2025-09-10T14:02:17Z","actor":{"id":"sig_12"},"action":"accepted","event":{"sequence":8,"method":"drawn"}}
```

After writing the seven streams and their referenced PDFs, this Python example produces the manifest for a directory named `export`.

```python
from datetime import datetime, timezone
from hashlib import file_digest
from pathlib import Path
import json

root = Path("export")
streams = "organizations users envelopes audit templates api_keys webhooks".split()
counts, files = {}, {}
for stream in streams:
    path = root / f"{stream}.jsonl"
    with path.open("rb") as lines:
        counts[stream] = sum(1 for _ in lines)
for path in [*(root / f"{s}.jsonl" for s in streams), *(root / "files").glob("*.pdf")]:
    with path.open("rb") as payload:
        files[path.relative_to(root).as_posix()] = file_digest(payload, "sha256").hexdigest()
manifest = dict(format="visisign-export/1", source="previous-visisign",
                exported_at=datetime.now(timezone.utc).isoformat(), counts=counts, files=files)
(root / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
```

## Legacy ID lookups

`legacy_ids` has primary key `(kind, legacy_id)`. The `source` and `parent` columns protect against reusing an ID for a different source or owner. The main lookup kinds are `organization`, `user`, `envelope`, `signer`, `template`, `api_key` and `webhook`. Values in `new_id` are internal destination IDs. An invite-only user has an `invite` mapping per membership with legacy ID `ORG:USER`. A trusted user's `membership` uses the same composite form and maps to the destination user. For a claimed invitation, read the resulting account ID from `invites.accepted_by`. The colon cannot occur in either input ID. Checking organisation ownership remains the caller's responsibility. For example, a destination query for a legacy request can use

```sql
SELECT e.id
FROM legacy_ids AS l JOIN envelopes AS e ON e.id = l.new_id
WHERE l.kind = 'envelope' AND l.legacy_id = ? AND e.org_id = ?;
```

## JSON Schemas

The following JSON Schema 2020-12 document defines the manifest and each line type. Select the entry by JSON Pointer, for example `#/$defs/manifest` or `#/$defs/envelopes`. The rules above supply cross-record, file-integrity and geometric constraints.

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$defs": {
    "manifest": {
      "type": "object",
      "properties": {
        "format": {"const": "visisign-export/1"},
        "source": {"type": "string", "minLength": 1},
        "exported_at": {"type": "string", "format": "date-time"},
        "counts": {
          "type": "object",
          "properties": {
            "organizations": {"type": "integer", "minimum": 0},
            "users": {"type": "integer", "minimum": 0},
            "envelopes": {"type": "integer", "minimum": 0},
            "audit": {"type": "integer", "minimum": 0},
            "templates": {"type": "integer", "minimum": 0},
            "api_keys": {"type": "integer", "minimum": 0},
            "webhooks": {"type": "integer", "minimum": 0}
          },
          "required": ["organizations", "users", "envelopes", "audit", "templates", "api_keys", "webhooks"],
          "additionalProperties": false
        },
        "files": {"type": "object", "additionalProperties": {"type": "string", "pattern": "^[0-9a-f]{64}$"}}
      },
      "required": ["format", "source", "exported_at", "counts", "files"],
      "additionalProperties": false
    },
    "organizations": {
      "type": "object",
      "properties": {
        "id": {"type": "string", "pattern": "^[A-Za-z0-9_-]{1,128}$"},
        "name": {"type": "string", "minLength": 1},
        "slug": {"type": "string", "pattern": "^[a-z0-9]+(-[a-z0-9]+)*$"},
        "created_at": {"type": "string", "format": "date-time"}
      },
      "required": ["id", "name", "slug", "created_at"],
      "additionalProperties": false
    },
    "membership": {
      "type": "object",
      "properties": {
        "org_id": {"type": "string", "pattern": "^[A-Za-z0-9_-]{1,128}$"},
        "role": {"enum": ["owner", "admin", "member"]}
      },
      "required": ["org_id", "role"],
      "additionalProperties": false
    },
    "users": {
      "type": "object",
      "properties": {
        "id": {"type": "string", "pattern": "^[A-Za-z0-9_-]{1,128}$"},
        "email": {"type": "string", "format": "email", "maxLength": 254},
        "name": {"type": "string"},
        "email_verified": {"type": "boolean"},
        "created_at": {"type": "string", "format": "date-time"},
        "memberships": {"type": "array", "items": {"$ref": "#/$defs/membership"}, "minItems": 1}
      },
      "required": ["id", "email", "name", "email_verified", "created_at", "memberships"],
      "additionalProperties": false
    },
    "file": {
      "type": "object",
      "properties": {
        "file": {"type": "string", "pattern": "^files/[0-9a-f]{64}\\.pdf$"},
        "sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"}
      },
      "required": ["file", "sha256"],
      "additionalProperties": false
    },
    "page": {
      "type": "object",
      "properties": {
        "width": {"type": "number", "exclusiveMinimum": 0},
        "height": {"type": "number", "exclusiveMinimum": 0}
      },
      "required": ["width", "height"],
      "additionalProperties": false
    },
    "documents": {
      "type": "object",
      "properties": {
        "original": {"$ref": "#/$defs/file"},
        "page_sizes": {"type": "array", "items": {"$ref": "#/$defs/page"}, "minItems": 1},
        "signed": {"$ref": "#/$defs/file"},
        "certificate": {"$ref": "#/$defs/file"}
      },
      "required": ["original", "page_sizes"],
      "additionalProperties": false
    },
    "rect": {
      "type": "object",
      "properties": {
        "x": {"type": "number", "minimum": 0, "maximum": 1},
        "y": {"type": "number", "minimum": 0, "maximum": 1},
        "width": {"type": "number", "exclusiveMinimum": 0, "maximum": 1},
        "height": {"type": "number", "exclusiveMinimum": 0, "maximum": 1}
      },
      "required": ["x", "y", "width", "height"],
      "additionalProperties": false
    },
    "signer": {
      "type": "object",
      "properties": {
        "id": {"type": "string", "pattern": "^[A-Za-z0-9_-]{1,128}$"},
        "email": {"type": "string", "format": "email", "maxLength": 254},
        "name": {"type": "string", "minLength": 1},
        "status": {"enum": ["pending", "waiting", "viewed", "signed", "declined"]},
        "role": {"type": "string"},
        "signed_at": {"type": "string", "format": "date-time"},
        "declined_at": {"type": "string", "format": "date-time"},
        "viewed_at": {"type": "string", "format": "date-time"},
        "ip": {"type": "string"},
        "user_agent": {"type": "string"}
      },
      "required": ["id", "email", "name", "status"],
      "additionalProperties": false
    },
    "field": {
      "type": "object",
      "properties": {
        "id": {"type": "string", "pattern": "^[A-Za-z0-9_-]{1,128}$"},
        "type": {"enum": ["signature", "initials", "date", "text", "checkbox", "number", "email", "phone"]},
        "page": {"type": "integer", "minimum": 1},
        "rect": {"$ref": "#/$defs/rect"},
        "required": {"type": "boolean"},
        "label": {"type": "string"},
        "value": {"type": "string"},
        "signer_id": {"type": "string", "pattern": "^[A-Za-z0-9_-]{1,128}$"},
        "mapping_key": {"type": "string", "pattern": "^[a-z0-9_]{1,64}$"}
      },
      "required": ["id", "type", "page", "rect", "required"],
      "additionalProperties": false
    },
    "template_field": {
      "type": "object",
      "properties": {
        "id": {"type": "string", "pattern": "^[A-Za-z0-9_-]{1,128}$"},
        "type": {"enum": ["signature", "initials", "date", "text", "checkbox", "number", "email", "phone"]},
        "page": {"type": "integer", "minimum": 1},
        "rect": {"$ref": "#/$defs/rect"},
        "required": {"type": "boolean"},
        "label": {"type": "string"},
        "value": {"type": "string"},
        "role_id": {"type": "string", "pattern": "^[A-Za-z0-9_-]{1,128}$"}
      },
      "required": ["id", "type", "page", "rect", "required", "role_id"],
      "additionalProperties": false
    },
    "envelopes": {
      "type": "object",
      "properties": {
        "id": {"type": "string", "pattern": "^[A-Za-z0-9_-]{1,128}$"},
        "org_id": {"type": "string", "pattern": "^[A-Za-z0-9_-]{1,128}$"},
        "created_by": {"type": "string", "pattern": "^[A-Za-z0-9_-]{1,128}$"},
        "title": {"type": "string", "minLength": 1},
        "message": {"type": "string"},
        "status": {"enum": ["draft", "sent", "completed", "declined", "voided", "expired"]},
        "created_at": {"type": "string", "format": "date-time"},
        "sent_at": {"type": "string", "format": "date-time"},
        "completed_at": {"type": "string", "format": "date-time"},
        "voided_at": {"type": "string", "format": "date-time"},
        "signing_order": {"enum": ["parallel", "sequential"]},
        "documents": {"$ref": "#/$defs/documents"},
        "signers": {"type": "array", "items": {"$ref": "#/$defs/signer"}, "minItems": 0},
        "fields": {"type": "array", "items": {"$ref": "#/$defs/field"}, "minItems": 0}
      },
      "required": ["id", "org_id", "title", "status", "created_at", "signing_order", "documents", "signers", "fields"],
      "additionalProperties": false
    },
    "audit": {
      "type": "object",
      "properties": {
        "envelope_id": {"type": "string", "pattern": "^[A-Za-z0-9_-]{1,128}$"},
        "time": {"type": "string", "format": "date-time"},
        "actor": {},
        "action": {"type": "string", "minLength": 1},
        "event": {}
      },
      "required": ["envelope_id", "time", "actor", "action", "event"],
      "additionalProperties": false
    },
    "role": {
      "type": "object",
      "properties": {
        "id": {"type": "string", "pattern": "^[A-Za-z0-9_-]{1,128}$"},
        "name": {"type": "string", "minLength": 1}
      },
      "required": ["id", "name"],
      "additionalProperties": false
    },
    "templates": {
      "type": "object",
      "properties": {
        "id": {"type": "string", "pattern": "^[A-Za-z0-9_-]{1,128}$"},
        "org_id": {"type": "string", "pattern": "^[A-Za-z0-9_-]{1,128}$"},
        "created_by": {"type": "string", "pattern": "^[A-Za-z0-9_-]{1,128}$"},
        "name": {"type": "string", "minLength": 1},
        "description": {"type": "string"},
        "created_at": {"type": "string", "format": "date-time"},
        "signing_order": {"enum": ["parallel", "sequential"]},
        "documents": {"$ref": "#/$defs/documents"},
        "roles": {"type": "array", "items": {"$ref": "#/$defs/role"}, "minItems": 0},
        "fields": {"type": "array", "items": {"$ref": "#/$defs/template_field"}, "minItems": 0}
      },
      "required": ["id", "org_id", "name", "created_at", "signing_order", "documents", "roles", "fields"],
      "additionalProperties": false
    },
    "api_keys": {
      "type": "object",
      "properties": {
        "id": {"type": "string", "pattern": "^[A-Za-z0-9_-]{1,128}$"},
        "org_id": {"type": "string", "pattern": "^[A-Za-z0-9_-]{1,128}$"},
        "created_by": {"type": "string", "pattern": "^[A-Za-z0-9_-]{1,128}$"},
        "name": {"type": "string", "minLength": 1},
        "sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
        "prefix": {"type": "string", "pattern": "^vsk_[0-9a-fA-F]{8}$"},
        "last4": {"type": "string", "pattern": "^[0-9a-fA-F]{4}$"},
        "created_at": {"type": "string", "format": "date-time"},
        "last_used_at": {"type": "string", "format": "date-time"},
        "revoked_at": {"type": "string", "format": "date-time"}
      },
      "required": ["id", "org_id", "name", "sha256", "created_at"],
      "additionalProperties": false
    },
    "webhooks": {
      "type": "object",
      "properties": {
        "id": {"type": "string", "pattern": "^[A-Za-z0-9_-]{1,128}$"},
        "org_id": {"type": "string", "pattern": "^[A-Za-z0-9_-]{1,128}$"},
        "url": {"type": "string", "minLength": 1},
        "events": {
          "type": "array",
          "items": {
            "enum": ["signature_request.sent", "signature_request.viewed", "signature_request.signed", "signature_request.declined", "signature_request.completed", "signature_request.expired", "signature_request.cancelled"]
          },
          "minItems": 0
        },
        "secret": {"type": "string", "minLength": 1},
        "created_at": {"type": "string", "format": "date-time"}
      },
      "required": ["id", "org_id", "url", "events", "secret", "created_at"],
      "additionalProperties": false
    }
  }
}
```
