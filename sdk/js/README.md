# @qala/client

Dependency-free TypeScript client for Qala: auth (password, TOTP, OAuth, passkeys), Data API, vector search, Storage, Realtime, forms and plugin endpoints. Runs in the browser and on Node 22.18+ (with type stripping, no build step).

```ts
import { createClient } from "@qala/client";

const qala = createClient({
  url: "https://api.example.com",
  project: 1,
  key: "qala_pk_v1_...", // in the browser, only the publishable (pk) key
  onSession: (s) => localStorage.setItem("qala", JSON.stringify(s)),
  session: JSON.parse(localStorage.getItem("qala") ?? "null"),
});

await qala.auth.signIn("ali@example.com", "password");
const notes = await qala.from("notes").select().gt("id", 10).order("id", { desc: true }).limit(20);
await qala.from("notes").insert({ body: "hello" }, { idempotencyKey: crypto.randomUUID() });
await qala.from("notes").update({ done: true }).eq("id", 3);
await qala.storage.upload("docs", `${qala.session!.user.id}/note.txt`, "hello", { contentType: "text/plain" });

const sub = qala.realtime.subscribe("notes", (e) => console.log(e.type, e.record), { after: 0 });
// sub.close();
```

Install: `npm install @qala/client` once it is published (see [Publishing](#publishing)); until then import
`sdk/js/src/index.ts` from a checkout.

- The access token is refreshed automatically 30 s before it expires; on a 401 the client refreshes once and retries. If the refresh is rejected too, the session is cleared (`onSession(null)`).
- If the user has TOTP enabled, `signIn` returns a second-factor challenge instead of a session:

  ```ts
  const r = await qala.auth.signIn(email, password);
  if (isMfaChallenge(r)) await qala.auth.verifyMfa(r.mfa_token, code); // code from the app or a recovery code
  ```

  Setup: `enrollTotp()` (`uri` for the QR code), `confirmTotp(code)` (returns the recovery codes once), `mfaStatus()`, `disableTotp(code)`.
- Paging large tables: keyset is cheaper than `offset`, e.g. `.order("id").gt("id", lastId).limit(50)`.
- OAuth: send the browser to `auth.oauthUrl("github", "https://app.example.com/callback")`; on the callback page call `auth.exchangeOAuthCode(new URL(location.href).searchParams.get("qala_code")!)`. `auth.oauthProviders()` lists the enabled providers.
- Passkeys: `auth.signInWithPasskey()` (no email), `auth.registerPasskey(name?)` for the signed-in user, `auth.passkeys()`, `auth.removePasskey(id)`. They use the browser's WebAuthn; elsewhere pass your own `WebAuthn` object.
- Sessions: `auth.sessions()` lists the user's open sessions, `auth.revokeSession(id)` ends one.
- Shaping rows: `from("posts").select("id,title,author:authors(email),comments(body)")` returns related rows
  through foreign keys (an object for one row, an array for many); on tables that allow aggregates,
  `select("status,count(),amount.sum()")` groups by the plain columns. Type the rows with `from<Row>()`.
- Signed links: `storage.createSignedUrl("docs", name, { expiresIn: 600 })` returns an absolute `url` that reads the
  object without a key until `expiresAt`.
- Vector search: `from("docs").search("embedding", vector, { k: 5 })`. Plugin endpoints: `qala.fn("name", body)`.
- Personal data: `exportMyData()` (once a day), `deleteAccount(password, code?)` (permanently deletes the account and its linked rows).
- Forms: `forms.prepare("contact")` (fetches and solves the challenge when the page opens), `forms.submit("contact", { name, email, message })`.
- Errors arrive as `QalaError`: `status`, `code`, `message`, `requestId`, `retryAfter`.
- `delete()` does not run without a filter.
- The secret (`sk`) key bypasses RLS: use it only on the server, from an environment variable; never put it in source code.

Development: `npm test` (Node's built-in test runner), type check with `npx -p typescript@6.0.2 tsc -p .`.

- Realtime subscriptions use a `fetch` stream (not `EventSource`, so headers can be sent). The server ends each stream
  after a few minutes and the client reconnects at once; after an error it waits with exponential backoff (at least
  `Retry-After`). Either way it resumes from the last event ID, so no change is missed; 4xx errors stop it. Options:
  `events: ["insert"]`, `onStatus` (`connecting`, `open`, `reconnecting`, `closed`), `retryMs`, `maxRetryMs`. The
  subscription has `lastEventId`, `status` and a `closed` promise. As an async iterator:

  ```ts
  for await (const e of qala.realtime.changes("notes", { signal })) console.log(e.type, e.pk);
  ```

## Publishing

`npm pack` builds `dist/` (JavaScript + type declarations) and shows the package; CI checks it on every push.
Publishing is a manual step: the **sdk-js publish** workflow (Actions tab) defaults to a dry run and needs the
`NPM_TOKEN` secret, approval in the `npm` environment and a version that is not on npm yet. Nothing is published
automatically.

Not yet: MCP helpers.
