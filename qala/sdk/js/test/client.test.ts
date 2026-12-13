import { test } from "node:test";
import assert from "node:assert/strict";
import { createClient, isMfaChallenge, QalaError, solveChallenge, type Session } from "../src/index.ts";

interface Call {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: unknown;
}

/** Sıradaki yanıtları dönen sahte `fetch`; gelen istekleri kaydeder. */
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
    assert.ok(r, `beklenmeyen istek: ${url}`);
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
  user: { id: "u1", email: "ali@ornek.com" },
});

test("giriş oturumu saklar ve sonraki isteklere Bearer ekler", async () => {
  const f = fake(json(200, session(1)), json(200, { id: "u1", email: "ali@ornek.com" }));
  const saved: (Session | null)[] = [];
  const c = createClient({ url: "https://api.test/", project: 7, key: "pk", fetch: f.fetch, onSession: (s) => saved.push(s) });
  await c.auth.signIn("ali@ornek.com", "parola");
  assert.equal(f.calls[0].url, "https://api.test/p/7/v1/auth/token?grant_type=password");
  assert.equal(f.calls[0].headers.authorization, undefined);
  assert.equal(f.calls[0].headers.apikey, "pk");
  assert.deepEqual(JSON.parse(f.calls[0].body as string), { email: "ali@ornek.com", password: "parola" });
  assert.equal(saved.length, 1);
  assert.ok(saved[0]?.expires_at);
  const u = await c.auth.user();
  assert.equal(u.email, "ali@ornek.com");
  assert.equal(f.calls[1].headers.authorization, "Bearer a1");
});

test("süresi dolmak üzere olan token istekten önce yenilenir", async () => {
  const f = fake(json(200, session(2)), json(200, []));
  const c = createClient({ url: "https://api.test", project: 7, key: "pk", fetch: f.fetch, session: { ...session(1), expires_at: Date.now() + 1000 } });
  await c.from("notes").select();
  assert.equal(f.calls[0].url, "https://api.test/p/7/v1/auth/token?grant_type=refresh_token");
  assert.deepEqual(JSON.parse(f.calls[0].body as string), { refresh_token: "r1" });
  assert.equal(f.calls[1].headers.authorization, "Bearer a2");
  assert.equal(c.session?.refresh_token, "r2");
});

test("401 alınca bir kez yenileyip tekrar dener; yenileme de 401 ise oturum silinir", async () => {
  const err = () => json(401, { error: { code: "unauthorized", message: "yetkisiz", request_id: "rid" } });
  const f = fake(err(), json(200, session(2)), json(200, [{ id: 1 }]));
  const c = createClient({ url: "https://api.test", project: 7, key: "pk", fetch: f.fetch, session: session(1) });
  assert.deepEqual(await c.from("notes").select(), [{ id: 1 }]);
  assert.equal(f.calls[2].headers.authorization, "Bearer a2");

  const g = fake(err(), err());
  const d = createClient({ url: "https://api.test", project: 7, key: "pk", fetch: g.fetch, session: session(1) });
  await assert.rejects(async () => await d.from("notes").select(), (e: unknown) => e instanceof QalaError && e.status === 401);
  assert.equal(d.session, null);
});

test("sorgu kurucusu filtre, sıra ve sayfalamayı Data API biçiminde yazar", async () => {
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

test("vektör araması filtreleri gövdeye taşır", async () => {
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

test("hata gövdesi QalaError olur; Retry-After okunur", async () => {
  const f = fake(json(429, { error: { code: "rate_limited", message: "yavaş", request_id: "r9" } }, { "retry-after": "2" }));
  const c = createClient({ url: "https://api.test", project: 7, key: "pk", fetch: f.fetch });
  await assert.rejects(async () => await c.from("notes"), (e: unknown) => {
    assert.ok(e instanceof QalaError);
    assert.equal(e.code, "rate_limited");
    assert.equal(e.requestId, "r9");
    assert.equal(e.retryAfter, 2);
    return true;
  });
});

test("storage: ad parçaları kodlanır, içerik türü gönderilir", async () => {
  const f = fake(
    json(201, { id: "o", name: "u1/ç ay.txt", owner: "u1", size: 5, content_type: "text/plain", created_at: "" }),
    new Response("selam", { status: 200 }),
    json(200, []),
    new Response(null, { status: 204 }),
  );
  const c = createClient({ url: "https://api.test", project: 7, key: "pk", fetch: f.fetch });
  await c.storage.upload("docs", "u1/ç ay.txt", "selam", { contentType: "text/plain" });
  assert.equal(f.calls[0].url, "https://api.test/p/7/v1/storage/docs/u1/%C3%A7%20ay.txt");
  assert.equal(f.calls[0].method, "PUT");
  assert.equal(f.calls[0].headers["content-type"], "text/plain");
  assert.equal(await (await c.storage.download("docs", "u1/ç ay.txt")).text(), "selam");
  await c.storage.list("docs", { prefix: "u1/", limit: 10 });
  assert.equal(f.calls[2].url, "https://api.test/p/7/v1/storage/docs?prefix=u1%2F&limit=10");
  await c.storage.remove("docs", "u1/ç ay.txt");
  assert.equal(f.calls[3].method, "DELETE");
});

test("çıkış oturumu siler ve yenileme token'ını sunucuya bildirir", async () => {
  const f = fake(new Response(null, { status: 204 }));
  const c = createClient({ url: "https://api.test", project: 7, key: "pk", fetch: f.fetch, session: session(1) });
  await c.auth.signOut();
  assert.equal(c.session, null);
  assert.deepEqual(JSON.parse(f.calls[0].body as string), { refresh_token: "r1" });
  assert.throws(() => createClient({ url: "x", project: 0, key: "pk" }), TypeError);
});

test("realtime: SSE olayları ayrıştırılır, kopunca Last-Event-ID ile devam edilir", async () => {
  const sse = (text: string) =>
    new Response(new Blob([text]).stream(), { status: 200, headers: { "content-type": "text/event-stream" } });
  const f = fake(
    sse(': ping\n\nid: 4\nevent: insert\ndata: {"pk":"1","record":{"id":1}}\n\nid: 5\nevent: delete\ndata: {"pk":"2","record":null}\n\n'),
    sse("id: 7\r\nevent: update\r\ndata: {\"pk\":\"1\",\"record\":{\"id\":1}}\r\n\r\n"),
    json(403, { error: { code: "forbidden", message: "yasak" } }),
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

test("TOTP açıksa giriş ikinci adım ister; oturum ancak kodla gelir", async () => {
  const f = fake(
    json(200, { mfa_required: true, mfa_token: "qala_mfa_x", expires_in: 300 }),
    json(200, session(3)),
    json(200, { recovery_codes: ["abcde-fghij"] }),
    new Response(null, { status: 204 }),
  );
  const c = createClient({ url: "https://api.test", project: 7, key: "pk", fetch: f.fetch });
  const r = await c.auth.signIn("ali@ornek.com", "parola");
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

test("veri dışa aktarma ve hesap silme oturumla gider; silmeden sonra oturum yok", async () => {
  const f = fake(
    json(200, session(4)),
    json(200, { user: { email: "ali@ornek.com" }, tables: {}, storage: [] }),
    json(200, { tables: {}, objects: [] }),
  );
  const c = createClient({ url: "https://api.test", project: 7, key: "pk", fetch: f.fetch });
  await c.auth.signIn("ali@ornek.com", "parola");
  const data = await c.auth.exportMyData();
  assert.equal((data.user as { email: string }).email, "ali@ornek.com");
  assert.equal(f.calls[1].url, "https://api.test/p/7/v1/auth/user/export");
  assert.equal(f.calls[1].headers.authorization, "Bearer a4");
  await c.auth.deleteAccount("parola", "123456");
  assert.equal(f.calls[2].url, "https://api.test/p/7/v1/auth/user/forget");
  assert.deepEqual(JSON.parse(f.calls[2].body as string), { password: "parola", code: "123456" });
  assert.equal(c.session, null);
});

test("form görevi çözülür ve gönderim tokenla gider", async () => {
  const salt = "abc";
  const challenge = "6ca13d52ca70c883e0f0bb101e425a89e8624de51db2d2392593af6a84118090";
  assert.equal(await solveChallenge({ salt, challenge, maxnumber: 200 }), 123);
  const f = fake(
    json(200, { token: "t1", algorithm: "SHA-256", salt, challenge, maxnumber: 200, min_wait_ms: 0 }),
    json(201, { id: "s1" }),
  );
  const c = createClient({ url: "https://api.test", project: 7, key: "pk", fetch: f.fetch, session: session(1) });
  const r = await c.forms.submit("iletisim", { ad: "Ayşe" });
  assert.equal(r.id, "s1");
  assert.equal(f.calls[0].url, "https://api.test/p/7/v1/forms/iletisim/challenge");
  assert.equal(f.calls[1].headers.authorization, undefined);
  assert.deepEqual(JSON.parse(f.calls[1].body as string), { token: "t1", number: 123, data: { ad: "Ayşe" } });
});
