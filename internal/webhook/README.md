# Outgoing webhooks

VisiSign sends an HTTPS `POST` to each of your endpoints when something happens to a signature
request. This page is for receivers: what arrives and how to check that it came from VisiSign.

## Events

| `type` | When |
|---|---|
| `signature_request.sent` | the request was sent to its signers |
| `signature_request.viewed` | a signer opened it |
| `signature_request.signed` | a signer finished signing |
| `signature_request.declined` | a signer declined |
| `signature_request.completed` | everyone signed; the signed PDF is ready |
| `signature_request.expired` | it expired before completion |
| `signature_request.cancelled` | the sender cancelled it |

## Request

```
POST /your/path HTTP/1.1
Content-Type: application/json
User-Agent: VisiSign-Webhooks/1.0
X-VisiSign-Event: signature_request.completed
X-VisiSign-Delivery: dlv_6f1c...
X-VisiSign-Signature: t=1800000000,v1=5257a869e7...

{"event":{"id":"evt_9a2b...","type":"signature_request.completed","created_at":"2026-12-13T09:00:00Z","timestamp":"2026-12-13T09:00:00Z"},
 "signature_request":{ ...same object as GET /v1/signature_requests/{id}... }}
```

- `X-VisiSign-Delivery` stays the same across retries of one event to one endpoint. Use it (or
  `event.id`) to ignore duplicates: a delivery can arrive more than once.
- Answer with any `2xx` status within 10 seconds. Anything else, a redirect, or a timeout is a
  failure. Redirects are never followed. Only the first 64 KB of your response body is kept.
- A failed delivery is tried 8 times in all. The waits between tries are about 30 s, 2 min, 10 min,
  1 h, 3 h, 6 h and 12 h, each moved up to 20 % either way, so about 22 hours in total.
- An endpoint that fails 10 attempts in a row is disabled and must be re-enabled by its owner
  (`PATCH /v1/webhooks/{id}` with `{"enabled": true}`).
- Endpoints must be `https://` and must resolve to public addresses only.

## Checking the signature

`X-VisiSign-Signature` is `t=<unix seconds>,v1=<hex>`, where the hex is
`HMAC-SHA256(key = your endpoint secret, message = "<t>.<raw request body>")`.

The key is the whole secret as shown, `whsec_` prefix included, used as text bytes. Always use the
**raw** body bytes as received; parsing and re-serialising the JSON changes them.

To check a request:

1. Split the header on `,`; take `t` and every `v1` value. Ignore other keys.
2. Refuse it if `t` is more than 5 minutes from your clock (this stops replays).
3. Compute the HMAC above and compare it to each `v1` with a constant-time comparison. Accept if
   one matches. (During a secret rotation a request may carry more than one `v1`.)

### Go

With this package:

```go
import "github.com/VisiOffice/sign/internal/webhook" // or copy Verify into your code

func handle(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		http.Error(w, "bad body", http.StatusBadRequest)
		return
	}
	if err := webhook.Verify(secret, r.Header.Get("X-VisiSign-Signature"), body, 5*time.Minute); err != nil {
		http.Error(w, "bad signature", http.StatusUnauthorized)
		return
	}
	// body is authentic; parse it and handle the event.
	w.WriteHeader(http.StatusNoContent)
}
```

Standard library only:

```go
func verify(secret, header string, body []byte, now time.Time) bool {
	var ts string
	var sigs []string
	for _, part := range strings.Split(header, ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(part), "=")
		switch k {
		case "t":
			ts = v
		case "v1":
			sigs = append(sigs, v)
		}
	}
	sec, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || now.Sub(time.Unix(sec, 0)).Abs() > 5*time.Minute {
		return false
	}
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(ts + "."))
	m.Write(body)
	want := m.Sum(nil)
	for _, s := range sigs {
		if got, err := hex.DecodeString(s); err == nil && hmac.Equal(got, want) {
			return true
		}
	}
	return false
}
```

### Node.js

```js
import crypto from "node:crypto";
import express from "express";

const secret = process.env.VISISIGN_WEBHOOK_SECRET; // whsec_...

function verify(header, rawBody, toleranceSec = 300) {
  if (!header) return false;
  let t = null;
  const sigs = [];
  for (const part of header.split(",")) {
    const [k, v] = part.trim().split("=", 2);
    if (k === "t") t = v;
    else if (k === "v1") sigs.push(v);
  }
  const ts = Number(t);
  if (!Number.isInteger(ts) || Math.abs(Date.now() / 1000 - ts) > toleranceSec) return false;
  const want = crypto.createHmac("sha256", secret).update(`${t}.`).update(rawBody).digest();
  return sigs.some((s) => {
    const got = Buffer.from(s, "hex");
    return got.length === want.length && crypto.timingSafeEqual(got, want);
  });
}

const app = express();
// express.raw keeps the exact bytes; express.json() would not.
app.post("/visisign", express.raw({ type: "application/json" }), (req, res) => {
  if (!verify(req.get("X-VisiSign-Signature"), req.body)) return res.sendStatus(401);
  const { event, signature_request } = JSON.parse(req.body.toString("utf8"));
  // handle event.type ...
  res.sendStatus(204);
});
```

## For VisiSign developers

`Service` (`webhook.New(db, client, render)`) stores endpoints, deliveries and attempts in its own
tables (migration 0014). Register its jobs with `Register(queue)` and call `Start(ctx)` once the
queue runs (cmd/visisign/serve.go does both). The dispatcher (`webhook.dispatch`, every 3 s) reads
each envelope's audit trail past its cursor (a trigger on `audit_events` records the newest
sequence number in the appending transaction, so events from any process are found), and
finalize's `webhook_events` outbox for `completed`, which waits until the envelope's other events
are dispatched and both finished files exist. It renders each affected envelope once through
`render` (internal/publicapi: the same object as `GET /v1/signature_requests/{id}`, as it is at
dispatch time) and queues one delivery per event and subscribed endpoint. Each delivery attempt
(`webhook.deliver`) is recorded before it is sent; a reclaimed attempt with an unknown outcome
counts as failed, and the delivery id stays the same across attempts. `Policy` disables an
endpoint after 10 failed attempts in a row.

Address safety: every attempt parses the URL (https only unless `Options.AllowHTTP`, no
credentials), resolves the host and refuses it if any answer is not public. The dialer resolves
again, dials only checked IPs, and its `Control` hook refuses any non-public address at connect
time, so DNS rebinding cannot reach internal services. Proxies from the environment are ignored.
Errors never contain the secret or the URL's query string.
