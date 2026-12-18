# Email verification and password recovery

Enable this optional feature with a trusted SMTP relay on the same host. Run
`qala migrate` and apply the [application-role grants](deploy.md) including
`email_actions` before restarting the server. Grant those permissions even with
SMTP disabled so account deletion can erase verification records.

```sh
export QALA_SMTP_RELAY=127.0.0.1:25250
export QALA_SMTP_FROM=no-reply@example.org
qala serve
```

Use your actual sender in deployment. Qala speaks unauthenticated SMTP only over
loopback. Configure the relay for upstream authentication, TLS, sender controls,
delivery monitoring and retries. The server accepts 16 simultaneous deliveries
per process and waits up to 10 seconds for each transfer. An accepted request
does not guarantee delivery. Interrupted or failed transfers require a new request.
No relay setting means the email endpoints return 404. This feature does not
require verification to sign in or link OAuth identities.

Visit `/p/<id>/account` with the project's publishable key. The Turkish account
page supports sign-up, password login, TOTP or recovery codes, verification,
password reset and logout. Its session lives in memory until expiry or reload.
Sign out explicitly to revoke the session on the server.

## API

Use the project API key with all endpoints below, relative to `/p/<id>/v1/auth/email`.
Send JSON bodies. Verification also needs the signed-in user's Bearer token.

| Method | Path | Body | Success |
|---|---|---|---|
| GET | /verification | | 200, `{"verified":true}` or false |
| POST | /verification/request | `{}` | 202 |
| POST | /verification | `{"code":"…"}` | 204 |
| POST | /recovery/request | `{"email":"user@example.org"}` | 202 |
| POST | /recovery | `{"email":"user@example.org","code":"…","password":"…","mfa":"…"}` | 204 |

Use the exact registered address, including case. The relay accepts ASCII addresses
with letters, digits and `._+-` in the local part. Unknown and unverified addresses
receive the same 202 response without delivery. A new code replaces the previous
one after a 60-second cooldown. Codes expire in 15 minutes and are bound to one
project, user, address, purpose and token version. Only SHA-256 digests persist.
A user with active TOTP must provide a current TOTP or unused recovery code in
`mfa`. Otherwise omit it. Resetting a password issues no session and revokes
existing sessions. Other replicas can cache the old token version for up to 15 seconds.
Project copies and project-level restores require a new email verification.

## Local browser test

Use a disposable project. Run the server with the variables above on
`127.0.0.1:8081` and leave port 25250 free for the test's SMTP sink. Install
Python Playwright and Chromium, optionally setting `CHROMIUM` to its executable.
The test creates one user with a random email in the project.

```sh
QALA_TEST_PROJECT=2 QALA_TEST_KEY_FILE=/path/to/publishable-key python3 scripts/account_smoke.py
```
