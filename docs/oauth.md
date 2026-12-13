# Sign in with OAuth

Users can sign in with GitHub, Google or your own OpenID Connect provider (Keycloak, Authentik, Zitadel …). The
flow is OAuth 2.0 authorization code + PKCE (S256) with a single-use `state`. Tokens issued by the provider are
not stored; Qala reads only the user's identity (`sub` / GitHub `id`) and verified email, then opens its own
session.

## Setup

1. Give the server its externally visible root URL: `QALA_PUBLIC_URL=https://api.example.com`. Without it the
   OAuth endpoints return `404`.
2. Add your application's origin to the project's CORS list. The address to return to after sign-in
   (`redirect_to`) can only be one of these origins.
3. Create an OAuth application in the provider's console and enter the callback URL:

   ```
   {QALA_PUBLIC_URL}/p/{project}/v1/auth/oauth/{name}/callback
   ```

4. Put the client secret in a file and add the provider (the secret is not written on the command line; it is
   stored with envelope encryption and rewrapped on master key rotation):

   ```sh
   qala auth oauth set 42 github --kind github --client-id Iv1.abc --client-secret-file ./github.secret
   qala auth oauth set 42 google --kind google --client-id 123.apps.googleusercontent.com --client-secret-file ./google.secret
   qala auth oauth set 42 acme --kind oidc --client-id qala \
     --authorize-url https://sso.example.com/realms/x/protocol/openid-connect/auth \
     --token-url https://sso.example.com/realms/x/protocol/openid-connect/token \
     --userinfo-url https://sso.example.com/realms/x/protocol/openid-connect/userinfo \
     --client-secret-file ./sso.secret
   qala auth oauth list 42
   qala auth oauth disable 42 github   # enable / rm
   ```

   Scopes can be changed with `--scopes "openid email"`. Defaults: GitHub `read:user user:email`, Google and OIDC
   `openid email`.

### The part that needs real credentials

Tests run against a fake OIDC provider running locally; for GitHub and Google the real client id and secret come
from your own account:

- **GitHub:** Settings → Developer settings → OAuth Apps → New OAuth App. "Authorization callback URL" is the
  address above. Create a client secret and save it to a file. The email is read from `/user/emails`; only the
  primary, verified address is accepted.
- **Google:** Google Cloud Console → APIs & Services → Credentials → OAuth client ID (Web application).
  "Authorized redirect URIs" is the address above. The `email` scope on the OAuth consent screen.
- **OIDC:** a confidential client, standard flow, PKCE S256 at your provider; the userinfo response must contain
  `sub`, `email` and `email_verified`.

## Flow (client)

```
GET /p/{id}/v1/auth/oauth                         → {"providers": ["github", ...]}  (apikey header)
GET /p/{id}/v1/auth/oauth/{name}?apikey=<pk>&redirect_to=https://app.example.com/login
    → 302 provider → 302 Qala callback endpoint
    → 302 https://app.example.com/login?qala_code=...   (or ?error=...)
POST /p/{id}/v1/auth/token?grant_type=oauth_code  {"code": "<qala_code>"}
    → session (second step if TOTP is on; same as password sign-in)
```

Since a browser redirect cannot carry headers, the publishable key (`pk`) goes in the query string. `qala_code` is
valid for 2 minutes and can be used once; session tokens are never written to the address bar. The sign-in
request (`state`) is valid for 10 minutes and is single use.

`error` values: `access_denied` (the user declined at the provider), `provider_error` (code exchange or user
lookup failed), `email_not_verified` (the provider gave no verified email), `email_taken` (an account with this
email was created another way), `invalid_request`, `server_error`.

## Security decisions

- **No automatic account linking.** Qala does not verify email on password sign-up; so if a password account
  with the same email exists, OAuth sign-in stops with `email_taken`. Otherwise someone could create a password
  account with the victim's email in advance and then take over the OAuth sign-in (pre-account takeover). This
  is a stricter form of the design's "link only by verified email" rule; linking can be enabled once email
  verification exists.
- The identity is matched by `(provider name, sub)` (`auth.identities`); it stays the same user even if the email
  changes. Deleting a provider and adding it back under the same name keeps the old identities; adding it under a
  different name creates new accounts.
- Only an email the provider has verified is accepted.
- The `redirect_to` origin must be in the project's CORS list (no open redirect); `javascript:` and addresses
  with user info are rejected. Redirect responses carry `Cache-Control: no-store` and
  `Referrer-Policy: no-referrer`.
- All requests to the provider go through the same SSRF-protected client as webhooks (private network addresses
  rejected, time and size limits).
- The password of an account created through OAuth is random and given to nobody; password sign-in is not
  possible for this account.
- The start endpoint is subject to the same per-IP request limit as the token endpoint.

## Deviations from the design and remaining work

- `id_token` is not verified; the user is read from userinfo with the access token, so there is no `nonce` (the
  code exchange is bound by PKCE and the client secret). This relies on the code going straight to the
  provider's token endpoint over TLS.
- Remaining: linking a second provider to an account while signed in, Sign in with Apple (`client_secret` JWT),
  an SDK helper, DPoP, including `auth.identities` in backup / branch / export, self-deletion of an OAuth account
  (`forget` asks for a password; admin deletion works), OIDC discovery (addresses are entered by hand).
