import { test } from "node:test";
import assert from "node:assert/strict";
import { createClient, isMfaChallenge, QalaError, solveChallenge, type Session } from "../src/index.ts";

interface Call {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: unknown;
}

/** Fake `fetch` that returns the queued responses in order; records incoming requests. */
function fake(...responses: Response[]) {
  const calls: Call[] = [];
  const fn = async (url: string | URL | Request, init: RequestInit = {}) => {
    calls.push({
      url: String(url),
      method: init.method ?? "GET",
      headers: init.headers as Record<string, string>,
      body: init.body,
    });
    const r = responses.shift();
    assert.ok(r, `unexpected request: ${url}`);
    return r;
  };
  return { calls, fetch: fn as typeof fetch };
}

const json = (status: number, body: unknown, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } });

const session = (n: number, expiresIn = 900): Session => ({
  access_token: `a${n}`,
  refresh_token: `r${n}`,
  token_type: "Bearer",
  expires_in: expiresIn,
  session_id: "s",
  user: { id: "u1", email: "alice@example.com" },
});

test("sign-in stores the session and adds Bearer to later requests", async () => {
  const f = fake(json(200, session(1)), json(200, { id: "u1", email: "alice@example.com" }));
  const saved: (Session | null)[] = [];
  const c = createClient({ url: "https://api.test/", project: 7, key: "pk", fetch: f.fetch, onSession: (s) => saved.push(s) });
  await c.auth.signIn("alice@example.com", "password");
  assert.equal(f.calls[0].url, "https://api.test/p/7/v1/auth/token?grant_type=password");
  assert.equal(f.calls[0].headers.authorization, undefined);
  assert.equal(f.calls[0].headers.apikey, "pk");
  assert.deepEqual(JSON.parse(f.calls[0].body as string), { email: "alice@example.com", password: "password" });
  assert.equal(saved.length, 1);
  assert.ok(saved[0]?.expires_at);
  const u = await c.auth.user();
  assert.equal(u.email, "alice@example.com");
  assert.equal(f.calls[1].headers.authorization, "Bearer a1");
});

test("a token about to expire is refreshed before the request", async () => {
  const f = fake(json(200, session(2)), json(200, []));
  const c = createClient({ url: "https://api.test", project: 7, key: "pk", fetch: f.fetch, session: { ...session(1), expires_at: Date.now() + 1000 } });
  await c.from("notes").select();
  assert.equal(f.calls[0].url, "https://api.test/p/7/v1/auth/token?grant_type=refresh_token");
  assert.deepEqual(JSON.parse(f.calls[0].body as string), { refresh_token: "r1" });
  assert.equal(f.calls[1].headers.authorization, "Bearer a2");
  assert.equal(c.session?.refresh_token, "r2");
});

test("on 401 it refreshes once and retries; if the refresh is also 401 the session is cleared", async () => {
  const err = () => json(401, { error: { code: "unauthorized", message: "unauthorized", request_id: "rid" } });
  const f = fake(err(), json(200, session(2)), json(200, [{ id: 1 }]));
  const c = createClient({ url: "https://api.test", project: 7, key: "pk", fetch: f.fetch, session: session(1) });
  assert.deepEqual(await c.from("notes").select(), [{ id: 1 }]);
  assert.equal(f.calls[2].headers.authorization, "Bearer a2");

  const g = fake(err(), err());
  const d = createClient({ url: "https://api.test", project: 7, key: "pk", fetch: g.fetch, session: session(1) });
  await assert.rejects(async () => await d.from("notes").select(), (e: unknown) => e instanceof QalaError && e.status === 401);
  assert.equal(d.session, null);
});

test("the query builder writes filters, ordering and paging in Data API form", async () => {
  const f = fake(json(200, []), json(200, [{ id: 3 }]), json(201, { id: 9 }), json(200, []));
  const c = createClient({ url: "https://api.test", project: 7, key: "pk", fetch: f.fetch });
  type Note = { id: number; body: string; done: boolean | null };
  await c.from<Note>("notes").select().gt("id", 10).eq("body", "a b").isNull("done").order("id", { desc: true }).limit(5).offset(10);
  const u = new URL(f.calls[0].url);
  assert.equal(u.pathname, "/p/7/v1/rest/notes");
  assert.deepEqual([...u.searchParams], [
    ["id", "gt.10"],
    ["body", "eq.a b"],
    ["done", "is.null"],
    ["order", "id.desc"],
    ["limit", "5"],
    ["offset", "10"],
  ]);
  await c.from<Note>("notes").update({ done: true }, { idempotencyKey: "k1" }).eq("id", 3);
  assert.equal(f.calls[1].method, "PATCH");
  assert.equal(f.calls[1].headers["idempotency-key"], "k1");
  assert.deepEqual(JSON.parse(f.calls[1].body as string), { done: true });
  assert.deepEqual(await c.from<Note>("notes").insert({ body: "x" }), { id: 9 });
  assert.equal(f.calls[2].method, "POST");
  await c.from<Note>("notes").delete().eq("id", 3);
  assert.equal(f.calls[3].method, "DELETE");
  await assert.rejects(async () => await c.from<Note>("notes").delete().limit(1), TypeError);
});

test("vector search moves filters into the body", async () => {
  const f = fake(json(200, [{ id: 1, _distance: 0 }]));
  const c = createClient({ url: "https://api.test", project: 7, key: "pk", fetch: f.fetch });
  type Item = { id: number; category: string; embedding: number[] };
  const rows = await c.from<Item>("items").eq("category", "a").search("embedding", [1, 0, 0], { k: 3, metric: "l2" });
  assert.equal(rows[0]._distance, 0);
  assert.equal(new URL(f.calls[0].url).pathname, "/p/7/v1/rest/items/search");
  assert.equal(f.calls[0].method, "POST");
  assert.deepEqual(JSON.parse(f.calls[0].body as string), {
    column: "embedding",
    vector: [1, 0, 0],
    k: 3,
    metric: "l2",
    filter: { category: "eq.a" },
  });
  await assert.rejects(c.from<Item>("items").limit(2).search("embedding", [1]), TypeError);
});

test("an error body becomes a QalaError; Retry-After is read", async () => {
  const f = fake(json(429, { error: { code: "rate_limited", message: "slow down", request_id: "r9" } }, { "retry-after": "2" }));
  const c = createClient({ url: "https://api.test", project: 7, key: "pk", fetch: f.fetch });
  await assert.rejects(async () => await c.from("notes"), (e: unknown) => {
    assert.ok(e instanceof QalaError);
    assert.equal(e.code, "rate_limited");
    assert.equal(e.requestId, "r9");
    assert.equal(e.retryAfter, 2);
    return true;
  });
});

test("storage: name segments are encoded, content type is sent", async () => {
  const f = fake(
    json(201, { id: "o", name: "u1/ç ay.txt", owner: "u1", size: 5, content_type: "text/plain", created_at: "" }),
    new Response("hello", { status: 200 }),
    json(200, []),
    new Response(null, { status: 204 }),
  );
  const c = createClient({ url: "https://api.test", project: 7, key: "pk", fetch: f.fetch });
  await c.storage.upload("docs", "u1/ç ay.txt", "hello", { contentType: "text/plain" });
  assert.equal(f.calls[0].url, "https://api.test/p/7/v1/storage/docs/u1/%C3%A7%20ay.txt");
  assert.equal(f.calls[0].method, "PUT");
  assert.equal(f.calls[0].headers["content-type"], "text/plain");
  assert.equal(await (await c.storage.download("docs", "u1/ç ay.txt")).text(), "hello");
  await c.storage.list("docs", { prefix: "u1/", limit: 10 });
  assert.equal(f.calls[2].url, "https://api.test/p/7/v1/storage/docs?prefix=u1%2F&limit=10");
  await c.storage.remove("docs", "u1/ç ay.txt");
  assert.equal(f.calls[3].method, "DELETE");
});

test("sign-out clears the session and reports the refresh token to the server", async () => {
  const f = fake(new Response(null, { status: 204 }));
  const c = createClient({ url: "https://api.test", project: 7, key: "pk", fetch: f.fetch, session: session(1) });
  await c.auth.signOut();
  assert.equal(c.session, null);
  assert.deepEqual(JSON.parse(f.calls[0].body as string), { refresh_token: "r1" });
  assert.throws(() => createClient({ url: "x", project: 0, key: "pk" }), TypeError);
});

test("realtime: SSE events are parsed; on disconnect it resumes with Last-Event-ID", async () => {
  const sse = (text: string) =>
    new Response(new Blob([text]).stream(), { status: 200, headers: { "content-type": "text/event-stream" } });
  const f = fake(
    sse(': ping\n\nid: 4\nevent: insert\ndata: {"pk":"1","record":{"id":1}}\n\nid: 5\nevent: delete\ndata: {"pk":"2","record":null}\n\n'),
    sse("id: 7\r\nevent: update\r\ndata: {\"pk\":\"1\",\"record\":{\"id\":1}}\r\n\r\n"),
    json(403, { error: { code: "forbidden", message: "forbidden" } }),
  );
  const c = createClient({ url: "https://api.test", project: 7, key: "pk", fetch: f.fetch });
  const got: string[] = [];
  const errors: unknown[] = [];
  await new Promise<void>((done) => {
    c.realtime.subscribe("notes", (e) => got.push(`${e.id}:${e.type}:${e.pk}`), {
      after: 0,
      retryMs: 1,
      onError: (e) => {
        errors.push(e);
        done();
      },
    });
  });
  assert.deepEqual(got, ["4:insert:1", "5:delete:2", "7:update:1"]);
  assert.equal(f.calls[0].headers["last-event-id"], "0");
  assert.equal(f.calls[1].headers["last-event-id"], "5");
  assert.equal(f.calls[2].headers["last-event-id"], "7");
  assert.ok(errors[0] instanceof QalaError && errors[0].status === 403);
});

test("with TOTP enabled sign-in needs a second step; the session comes only with the code", async () => {
  const f = fake(
    json(200, { mfa_required: true, mfa_token: "qala_mfa_x", expires_in: 300 }),
    json(200, session(3)),
    json(200, { recovery_codes: ["abcde-fghij"] }),
    new Response(null, { status: 204 }),
  );
  const c = createClient({ url: "https://api.test", project: 7, key: "pk", fetch: f.fetch });
  const r = await c.auth.signIn("alice@example.com", "password");
  assert.ok(isMfaChallenge(r));
  assert.equal(c.session, null);
  await c.auth.verifyMfa(r.mfa_token, "123456");
  assert.equal(f.calls[1].url, "https://api.test/p/7/v1/auth/token?grant_type=mfa");
  assert.equal(f.calls[1].headers.authorization, undefined);
  assert.deepEqual(JSON.parse(f.calls[1].body as string), { mfa_token: "qala_mfa_x", code: "123456" });
  assert.equal(c.session?.access_token, "a3");
  assert.deepEqual(await c.auth.confirmTotp("654321"), ["abcde-fghij"]);
  assert.equal(f.calls[2].url, "https://api.test/p/7/v1/auth/mfa/totp/confirm");
  assert.equal(f.calls[2].headers.authorization, "Bearer a3");
  await c.auth.disableTotp("abcde-fghij");
  assert.equal(f.calls[3].method, "DELETE");
});

test("data export and account deletion use the session; no session after deletion", async () => {
  const f = fake(
    json(200, session(4)),
    json(200, { user: { email: "alice@example.com" }, tables: {}, storage: [] }),
    json(200, { tables: {}, objects: [] }),
  );
  const c = createClient({ url: "https://api.test", project: 7, key: "pk", fetch: f.fetch });
  await c.auth.signIn("alice@example.com", "password");
  const data = await c.auth.exportMyData();
  assert.equal((data.user as { email: string }).email, "alice@example.com");
  assert.equal(f.calls[1].url, "https://api.test/p/7/v1/auth/user/export");
  assert.equal(f.calls[1].headers.authorization, "Bearer a4");
  await c.auth.deleteAccount("password", "123456");
  assert.equal(f.calls[2].url, "https://api.test/p/7/v1/auth/user/forget");
  assert.deepEqual(JSON.parse(f.calls[2].body as string), { password: "password", code: "123456" });
  assert.equal(c.session, null);
});

test("the form challenge is solved and the submission carries the token", async () => {
  const salt = "abc";
  const challenge = "6ca13d52ca70c883e0f0bb101e425a89e8624de51db2d2392593af6a84118090";
  assert.equal(await solveChallenge({ salt, challenge, maxnumber: 200 }), 123);
  const f = fake(
    json(200, { token: "t1", algorithm: "SHA-256", salt, challenge, maxnumber: 200, min_wait_ms: 0 }),
    json(201, { id: "s1" }),
  );
  const c = createClient({ url: "https://api.test", project: 7, key: "pk", fetch: f.fetch, session: session(1) });
  const r = await c.forms.submit("contact", { name: "Alice" });
  assert.equal(r.id, "s1");
  assert.equal(f.calls[0].url, "https://api.test/p/7/v1/forms/contact/challenge");
  assert.equal(f.calls[1].headers.authorization, undefined);
  assert.deepEqual(JSON.parse(f.calls[1].body as string), { token: "t1", number: 123, data: { name: "Alice" } });
});

test("plugin endpoints, sessions and OAuth", async () => {
  const f = fake(
    json(200, { ok: true }),
    json(200, [{ id: "s1", started_at: "", last_refreshed_at: null, expires_at: "" }]),
    new Response(null, { status: 204 }),
    json(200, { providers: ["github"] }),
    json(200, session(2)),
  );
  const c = createClient({ url: "https://api.test", project: 7, key: "pk", fetch: f.fetch, session: session(1) });
  assert.deepEqual(await c.fn("hello", { n: 1 }), { ok: true });
  assert.equal(f.calls[0].url, "https://api.test/p/7/v1/fn/hello");
  assert.equal(f.calls[0].method, "POST");
  assert.equal(f.calls[0].headers.authorization, "Bearer a1");
  assert.deepEqual(JSON.parse(f.calls[0].body as string), { n: 1 });
  assert.equal((await c.auth.sessions())[0].id, "s1");
  await c.auth.revokeSession("s1");
  assert.equal(f.calls[2].url, "https://api.test/p/7/v1/auth/sessions/s1");
  assert.equal(f.calls[2].method, "DELETE");
  assert.deepEqual(await c.auth.oauthProviders(), ["github"]);
  assert.equal(
    c.auth.oauthUrl("github", "https://app.test/cb"),
    "https://api.test/p/7/v1/auth/oauth/github?apikey=pk&redirect_to=https%3A%2F%2Fapp.test%2Fcb",
  );
  await c.auth.exchangeOAuthCode("abc");
  assert.equal(f.calls[4].url, "https://api.test/p/7/v1/auth/token?grant_type=oauth_code");
  assert.deepEqual(JSON.parse(f.calls[4].body as string), { code: "abc" });
  assert.equal(c.session?.access_token, "a2");
});

test("passkey sign-in and registration go through the given WebAuthn", async () => {
  const seen: unknown[] = [];
  const webauthn = {
    get: async (o: unknown) => (seen.push(o), { toJSON: () => ({ id: "cred-get" }) }),
    create: async (o: unknown) => (seen.push(o), { toJSON: () => ({ id: "cred-create" }) }),
  };
  const f = fake(
    json(200, { challenge_id: "c1", options: { challenge: "x" } }),
    json(200, session(3)),
    json(200, { challenge_id: "c2", options: { challenge: "y" } }),
    json(201, { id: "pk1" }),
  );
  const c = createClient({ url: "https://api.test", project: 7, key: "pk", fetch: f.fetch });
  await c.auth.signInWithPasskey(webauthn);
  assert.equal(f.calls[0].url, "https://api.test/p/7/v1/auth/passkeys/login/options");
  assert.deepEqual(JSON.parse(f.calls[1].body as string), { challenge_id: "c1", credential: { id: "cred-get" } });
  assert.equal(c.session?.access_token, "a3");
  assert.equal(await c.auth.registerPasskey("laptop", webauthn), "pk1");
  assert.equal(f.calls[2].headers.authorization, "Bearer a3");
  assert.deepEqual(JSON.parse(f.calls[3].body as string), {
    challenge_id: "c2",
    credential: { id: "cred-create" },
    name: "laptop",
  });
  assert.deepEqual(seen, [{ challenge: "x" }, { challenge: "y" }]);
});

test("without WebAuthn in the environment passkeys fail with a clear error", async () => {
  const f = fake(json(200, { challenge_id: "c1", options: {} }));
  const c = createClient({ url: "https://api.test", project: 7, key: "pk", fetch: f.fetch });
  await assert.rejects(
    async () => await c.auth.signInWithPasskey(),
    (e: unknown) => e instanceof QalaError && e.code === "passkeys_unsupported",
  );
});

const sse = (text: string) =>
  new Response(new Blob([text]).stream(), { status: 200, headers: { "content-type": "text/event-stream" } });

test("select() with columns writes select=; search refuses it; delete still needs a filter", async () => {
  const f = fake(json(200, []), json(200, []), json(200, []));
  const c = createClient({ url: "https://api.test", project: 7, key: "pk", fetch: f.fetch });
  await c.from("posts").select("id, title:name, author:authors(email), comments(body)").eq("id", 1);
  const u = new URL(f.calls[0].url);
  assert.equal(u.searchParams.get("select"), "id,title:name,author:authors(email),comments(body)");
  assert.equal(u.searchParams.get("id"), "eq.1");
  await c.from("orders").select(["status", "count()", "amount.sum()"]);
  assert.equal(new URL(f.calls[1].url).searchParams.get("select"), "status,count(),amount.sum()");
  await c.from("orders").select("");
  assert.equal(new URL(f.calls[2].url).searchParams.has("select"), false);
  await assert.rejects(c.from("docs").select("id").search("embedding", [1, 2]), TypeError);
  await assert.rejects(Promise.resolve(c.from("docs").select("id").delete()), TypeError);
});

test("storage: a signed URL is requested for the object and made absolute", async () => {
  const f = fake(json(200, { url: "/p/7/v1/storage-url/docs/a%20b/c.txt?t=1&kid=1&sig=x", expires_at: "2026-12-14T00:00:00Z" }));
  const c = createClient({ url: "https://api.test/base/", project: 7, key: "pk", fetch: f.fetch });
  const s = await c.storage.createSignedUrl("docs", "a b/c.txt", { expiresIn: 60 });
  assert.equal(f.calls[0].url, "https://api.test/base/p/7/v1/storage-url/docs/a%20b/c.txt");
  assert.equal(f.calls[0].method, "POST");
  assert.deepEqual(JSON.parse(f.calls[0].body as string), { expires_in: 60 });
  assert.equal(s.url, "https://api.test/base/p/7/v1/storage-url/docs/a%20b/c.txt?t=1&kid=1&sig=x");
  assert.equal(s.expiresAt, "2026-12-14T00:00:00Z");
});

test("realtime: event filter, status, lastEventId, Retry-After and closed", async () => {
  const f = fake(
    sse('id: 1\nevent: insert\ndata: {"pk":"1","record":{"id":1}}\n\nid: 2\nevent: update\ndata: {"pk":"1","record":{"id":1}}\n\n'),
    json(503, { error: { code: "unavailable", message: "busy" } }, { "retry-after": "0.05" }),
    json(404, { error: { code: "not_found", message: "no table" } }),
  );
  const c = createClient({ url: "https://api.test", project: 7, key: "pk", fetch: f.fetch });
  const got: number[] = [];
  const statuses: string[] = [];
  const started = Date.now();
  const sub = c.realtime.subscribe("notes", (e) => got.push(e.id), {
    events: ["update"],
    retryMs: 1,
    onStatus: (s) => statuses.push(s),
  });
  await sub.closed;
  assert.ok(Date.now() - started >= 45, "Retry-After is respected");
  assert.deepEqual(got, [2]);
  assert.equal(sub.lastEventId, 2);
  assert.equal(sub.status, "closed");
  assert.deepEqual(statuses, ["connecting", "open", "connecting", "reconnecting", "connecting", "closed"]);
  assert.equal(f.calls[2].headers["last-event-id"], "2");
});

test("realtime: changes() iterates events and closes when the loop ends", async () => {
  const f = fake(sse('id: 3\nevent: insert\ndata: {"pk":"9","record":{"id":9}}\n\nid: 4\nevent: insert\ndata: {"pk":"10","record":{"id":10}}\n\n'));
  const c = createClient({ url: "https://api.test", project: 7, key: "pk", fetch: f.fetch });
  const got: string[] = [];
  for await (const e of c.realtime.changes<{ id: number }>("notes", { after: 2 })) {
    got.push(`${e.id}:${e.record?.id}`);
    if (got.length === 2) break;
  }
  assert.deepEqual(got, ["3:9", "4:10"]);

  const g = fake(json(403, { error: { code: "forbidden", message: "forbidden" } }));
  const d = createClient({ url: "https://api.test", project: 7, key: "pk", fetch: g.fetch });
  await assert.rejects(
    (async () => {
      for await (const _ of d.realtime.changes("secret")) {
        // no events
      }
    })(),
    (e: unknown) => e instanceof QalaError && e.status === 403,
  );
});

test("email verification uses the session, password recovery is anonymous and clears it", async () => {
  const f = fake(new Response(null, { status: 202 }), new Response(null, { status: 204 }),
    json(200, { verified: true }), new Response(null, { status: 202 }), new Response(null, { status: 204 }));
  const c = createClient({ url: "https://api.test", project: 7, key: "pk", fetch: f.fetch });
  c.setSession(session(1));
  await c.auth.requestEmailVerification();
  await c.auth.verifyEmail("abc");
  assert.equal(await c.auth.emailVerified(), true);
  await c.auth.requestPasswordReset("alice@example.com");
  await c.auth.resetPassword("alice@example.com", "def", "new password", "123456");
  assert.equal(c.session, null);
  assert.deepEqual(f.calls.map(r => r.headers.authorization), ["Bearer a1","Bearer a1","Bearer a1",undefined,undefined]);
  assert.deepEqual(f.calls.map(r => r.url.split("/auth/email/")[1]), [
    "verification/request","verification","verification","recovery/request","recovery",
  ]);
  assert.deepEqual(JSON.parse(f.calls[4].body as string), {
    email: "alice@example.com", code: "def", password: "new password", mfa: "123456",
  });
});
