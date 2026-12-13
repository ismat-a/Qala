# Passkey (WebAuthn) sign-in

Instead of a password, the user signs in with a passkey on their device (Touch ID, Windows Hello, a phone, a
security key). Qala does the verification itself (`crates/qala-webauthn`); no external service or key is needed.

## Enabling

Passkeys are enabled per project. The RP ID is your application's domain; origins are the addresses where the
sign-in page is opened:

```sh
qala project passkeys 3 --rp-id example.com --origin https://app.example.com --origin https://example.com
qala project passkeys 3 --off
```

- An origin must be `https://` (`http://` only for `localhost`) and must be the RP ID itself or a subdomain of it.
- If the RP ID changes later, old passkeys stop working (the browser treats them as belonging to another site).
- In a project without this setting, every passkey endpoint returns `422`.

## Endpoints

| Endpoint | Description |
|---|---|
| `POST /p/{id}/v1/auth/passkeys/register/options` | Bearer → `{challenge_id, options}`; `options` is used in the browser with `PublicKeyCredential.parseCreationOptionsFromJSON` |
| `POST /p/{id}/v1/auth/passkeys/register` | Bearer, `{challenge_id, credential, name?}` (`credential`: `toJSON()` of the result of `navigator.credentials.create()`) → 201 `{id}` |
| `GET /p/{id}/v1/auth/passkeys` | Bearer → `[{id, name, backed_up, created_at, last_used_at}]` |
| `DELETE /p/{id}/v1/auth/passkeys/{passkey}` | Bearer → 204 |
| `POST /p/{id}/v1/auth/passkeys/login/options` | `apikey` → `{challenge_id, options}` (`parseRequestOptionsFromJSON`); no email is asked |
| `POST /p/{id}/v1/auth/passkeys/login` | `apikey`, `{challenge_id, credential}` → session (same shape as password sign-in) |

Browser side:

```js
const r = await fetch(`${url}/auth/passkeys/login/options`, { method: "POST", headers }).then((r) => r.json());
const cred = await navigator.credentials.get({
  publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(r.options),
});
const session = await fetch(`${url}/auth/passkeys/login`, {
  method: "POST",
  headers,
  body: JSON.stringify({ challenge_id: r.challenge_id, credential: cred.toJSON() }),
}).then((r) => r.json());
```

## Security decisions

- **User verification is required (UV).** A passkey provides two factors together ("something you have" +
  "something you know/are"); so a user with TOTP enabled signs in with a passkey without a second step.
- **Challenges are single use and last 5 minutes**, and are kept in meta; a registration challenge is bound to
  the user.
- **Discoverable credentials** (`residentKey: required`): sign-in does not ask for an email; the user handle
  (a random user id) comes from the device and is compared with the registered owner.
- **If the signature counter goes backwards** (a sign of a cloned key) the sign-in is rejected; with concurrent
  sign-ins the counter is only written forwards.
- Supported algorithms: ES256, EdDSA, RS256 (at least 2048 bits). No attestation is requested (`none`).
- At most 20 passkeys per user. Sign out and password changes do not delete passkeys; new sessions are opened
  with the current `token_version`.
- When a user is forgotten (`/auth/user/forget`, admin deletion), their passkeys and pending challenges are
  deleted too.

## Setup note

Meta migration 0015 adds two tables. If you use separate roles, after `qala migrate`:

```sql
GRANT SELECT, INSERT, UPDATE, DELETE ON passkeys, webauthn_challenges TO qala_app;
```

## Remaining

- Attestation verification and an AAGUID allow list (corporate device restrictions).
- Conditional UI (`mediation: "conditional"`) and SDK helpers; for now the few lines above are enough.
- An `amr: ["pop", "hwk"]` claim in the access token (together with the `aal` / `amr` gap in TOTP).
- Creating an account with a passkey (for now, sign up with email + password first, then add a passkey).
