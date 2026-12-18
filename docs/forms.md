# Public forms

Sessionless write endpoints such as a contact form, newsletter sign-up or feedback. Visitors submit with the
publishable (`pk`) key; you manage forms with the secret (`sk`) key. The default bot protection depends on no
third-party service.

## Definition

The project console under `/p/<id>/admin` includes a visual editor in **Formlar**.
A new form uses `PUT /p/{id}/v1/forms/{form}?create_only=true`. If another operator
has already created that name, the server returns HTTP 409 and preserves the existing
definition. The default PUT replaces an existing definition and keeps submissions.
Concurrent edits to an existing form use last-write-wins.

```sh
curl -X PUT https://api.example.com/p/1/v1/forms/contact \
  -H "apikey: $QALA_SECRET_KEY" -H 'content-type: application/json' -d '{
    "fields": [
      {"name": "name", "type": "text", "required": true},
      {"name": "email", "type": "email", "required": true},
      {"name": "message", "type": "long", "max": 2000}
    ],
    "honeypot": "website"
  }'
```

Field types: `text` (single line, at most 200 by default), `long` (multi-line, 5000), `email`, `number`, `bool`.
A submission with a field that is not in the definition is rejected. `pow_max` (default 50000) is the
proof-of-work difficulty; `enabled: false` disables the form.

## On your site

```ts
const qala = createClient({ url, project: 1, key: "pk_..." });
qala.forms.prepare("contact");          // on page load: fetch the challenge, solve it in the background
await qala.forms.submit("contact", { name, email, message });
```

Without the SDK: `GET /p/{id}/v1/forms/{form}/challenge` → `{token, salt, challenge, maxnumber}`; find the `n`
for which `sha256(salt + n) = challenge`; `POST /p/{id}/v1/forms/{form}` with the body
`{"token", "number": n, "data": {...}}`. The challenge uses the ALTCHA format.

## Bot protection

| Layer | Behaviour |
|---|---|
| Single-use challenge | Every submission spends a challenge; a challenge is valid for 2 hours and cannot be reused |
| Proof of work (SHA-256) | A wrong solution is rejected and spends the challenge; makes bulk submissions expensive |
| Timing | A submission arriving within 3 seconds of the challenge goes to the spam box |
| Honeypot field | If the invisible field is filled, the submission goes to the spam box; the field is not stored |
| Content | More than 2 links, a disposable email domain, the same content within the last day: spam box |
| Rate limit | Per IP (the same limiter as the auth endpoints) |
| Data | Line breaks in a single-line field, control characters, an invalid email: 400 |

A submission that looks like spam is not rejected; it gets `201` and is silently written to the spam box, so the
bot does not learn what was caught. Nothing is deleted; you review the spam box yourself.

## Inbox and notifications

- `GET /p/{id}/v1/forms/{form}/submissions?spam=false&limit=50&before=<id>` (sk): newest first.
- `PATCH /p/{id}/v1/forms/{form}/submissions/{sid}` `{"spam": false}`: moves between boxes.
- `DELETE /p/{id}/v1/forms/{form}/submissions/{sid}`, `DELETE /p/{id}/v1/forms/{form}` (with its submissions).
- Every non-spam submission writes a `form.submitted` event in the same transaction; a webhook
  (`qala webhooks add ... --events form.submitted`) receives the submission with its field values.
- Submissions are kept for 90 days.

## Limits

- No email notifications (Qala cannot send email yet); connect a webhook instead.
- No file fields.
- No optional CAPTCHA (Turnstile, hCaptcha).
- A plain HTML form without JavaScript cannot submit directly: solving the challenge needs client code.
