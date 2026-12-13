// Qala istemcisi (Faz 4, ilk dilim). Bağımlılık yok: yalnızca `fetch`.
// Node'da derleme adımı olmadan çalışır (tür silme, Node 22.18+); bu yüzden yalnızca silinebilir
// TypeScript sözdizimi kullanılır (enum, namespace, parametre özelliği yok).
//
// Anahtar: tarayıcıda yalnızca yayımlanabilir (`qala_pk_...`) anahtar. Gizli (`qala_sk_...`)
// anahtar RLS'yi atlar; yalnızca sunucuda, ortam değişkeninden okunur.

export type Fetch = typeof fetch;

export interface ClientOptions {
  /** Qala sunucusu, ör. `https://api.ornek.com`. */
  url: string;
  /** Proje kimliği. */
  project: number;
  /** API anahtarı. */
  key: string;
  /** Test ve özel ortamlar için. */
  fetch?: Fetch;
  /** Oturum değişince çağrılır (kaydetmek için); çıkışta `null`. */
  onSession?: (session: Session | null) => void;
  /** Önceden kaydedilmiş oturum. */
  session?: Session | null;
}

export interface User {
  id: string;
  email: string;
}

export interface Session {
  access_token: string;
  refresh_token: string;
  token_type: string;
  expires_in: number;
  session_id: string;
  user: User;
  /** İstemcinin hesapladığı bitiş (unix ms). */
  expires_at?: number;
}

/** Parola doğru, ikinci adım (TOTP ya da kurtarma kodu) bekleniyor: `auth.verifyMfa`. */
export interface MfaChallenge {
  mfa_required: true;
  mfa_token: string;
  expires_in: number;
}

export function isMfaChallenge(r: Session | MfaChallenge): r is MfaChallenge {
  return (r as MfaChallenge).mfa_required === true;
}

export interface MfaStatus {
  totp: "none" | "pending" | "active";
  recovery_codes_left: number;
}

/** Yarım TOTP kaydı: `uri` QR kod olarak gösterilir, `secret` elle girmek için. */
export interface TotpEnrollment {
  secret: string;
  uri: string;
}

/** Sunucunun hata gövdesi `{error: {code, message, request_id}}`. */
export class QalaError extends Error {
  readonly status: number;
  readonly code: string;
  readonly requestId: string | undefined;
  readonly retryAfter: number | undefined;

  constructor(status: number, code: string, message: string, requestId?: string, retryAfter?: number) {
    super(message);
    this.name = "QalaError";
    this.status = status;
    this.code = code;
    this.requestId = requestId;
    this.retryAfter = retryAfter;
  }
}

/** Erişim token'ı bitmeden bu kadar önce yenilenir. */
const REFRESH_MARGIN_MS = 30_000;

type Body = BodyInit | null | undefined;

interface RequestOptions {
  method?: string;
  query?: URLSearchParams;
  json?: unknown;
  body?: Body;
  headers?: Record<string, string>;
  /** Oturum token'ı eklenmez (auth uçları). */
  anonymous?: boolean;
  /** Yanıt gövdesi ham döner. */
  raw?: boolean;
  signal?: AbortSignal;
}

export class QalaClient {
  readonly auth: AuthApi;
  readonly storage: StorageApi;
  readonly realtime: RealtimeApi;
  readonly forms: FormsApi;
  readonly #url: string;
  readonly #key: string;
  readonly #fetch: Fetch;
  readonly #onSession: ((s: Session | null) => void) | undefined;
  #session: Session | null;
  #refreshing: Promise<Session> | null = null;

  constructor(opts: ClientOptions) {
    if (!Number.isInteger(opts.project) || opts.project <= 0) {
      throw new TypeError("project pozitif bir tam sayı olmalı");
    }
    this.#url = `${opts.url.replace(/\/+$/, "")}/p/${opts.project}`;
    this.#key = opts.key;
    this.#fetch = opts.fetch ?? globalThis.fetch.bind(globalThis);
    this.#onSession = opts.onSession;
    this.#session = opts.session ?? null;
    this.auth = new AuthApi(this);
    this.storage = new StorageApi(this);
    this.realtime = new RealtimeApi(this);
    this.forms = new FormsApi(this);
  }

  /** Data API sorgusu: `client.from("notes").select().eq("id", 1)`. */
  from<T = Record<string, unknown>>(table: string): Table<T> {
    return new Table<T>(this, table);
  }

  get session(): Session | null {
    return this.#session;
  }

  /** @internal */
  setSession(s: Session | null): void {
    if (s && s.expires_at === undefined) {
      s = { ...s, expires_at: Date.now() + s.expires_in * 1000 };
    }
    this.#session = s;
    this.#onSession?.(s);
  }

  /** @internal Süresi dolmak üzereyse yeniler; aynı anda tek yenileme. */
  async accessToken(force = false): Promise<string | null> {
    const s = this.#session;
    if (!s) return null;
    const due = s.expires_at !== undefined && s.expires_at - Date.now() < REFRESH_MARGIN_MS;
    if (!force && !due) return s.access_token;
    this.#refreshing ??= this.auth.refresh().finally(() => {
      this.#refreshing = null;
    });
    return (await this.#refreshing).access_token;
  }

  /** @internal */
  async request(path: string, opts: RequestOptions = {}): Promise<unknown> {
    const send = async (token: string | null) => {
      const headers: Record<string, string> = { apikey: this.#key, ...opts.headers };
      if (token) headers.authorization = `Bearer ${token}`;
      let body: Body = opts.body;
      if (opts.json !== undefined) {
        headers["content-type"] = "application/json";
        body = JSON.stringify(opts.json);
      }
      const q = opts.query && [...opts.query].length ? `?${opts.query}` : "";
      return this.#fetch(`${this.#url}${path}${q}`, {
        method: opts.method ?? "GET",
        headers,
        body,
        signal: opts.signal,
      });
    };
    let token = opts.anonymous ? null : await this.accessToken();
    let res = await send(token);
    // Token sunucuda geçersiz sayıldıysa (ör. saat farkı) bir kez yenileyip tekrar dener.
    if (res.status === 401 && token) {
      token = await this.accessToken(true);
      res = await send(token);
    }
    if (!res.ok) throw await toError(res);
    if (opts.raw) return res;
    if (res.status === 204) return null;
    const text = await res.text();
    return text ? JSON.parse(text) : null;
  }
}

async function toError(res: Response): Promise<QalaError> {
  let code = "http_error";
  let message = `HTTP ${res.status}`;
  let requestId = res.headers.get("x-request-id") ?? undefined;
  try {
    const b = (await res.json()) as { error?: { code?: string; message?: string; request_id?: string } };
    code = b.error?.code ?? code;
    message = b.error?.message ?? message;
    requestId = b.error?.request_id ?? requestId;
  } catch {
    // Gövde JSON değil (ör. zaman aşımı); durum kodu yeter.
  }
  const ra = res.headers.get("retry-after");
  return new QalaError(res.status, code, message, requestId, ra ? Number(ra) : undefined);
}

export function createClient(opts: ClientOptions): QalaClient {
  return new QalaClient(opts);
}

export class AuthApi {
  readonly #c: QalaClient;

  constructor(c: QalaClient) {
    this.#c = c;
  }

  async signUp(email: string, password: string): Promise<Session> {
    const s = (await this.#c.request("/v1/auth/signup", {
      method: "POST",
      json: { email, password },
      anonymous: true,
    })) as Session;
    this.#c.setSession(s);
    return s;
  }

  /** Kullanıcının TOTP'si açıksa oturum yerine `MfaChallenge` döner (`isMfaChallenge`). */
  async signIn(email: string, password: string): Promise<Session | MfaChallenge> {
    const r = (await this.#c.request("/v1/auth/token", {
      method: "POST",
      query: new URLSearchParams({ grant_type: "password" }),
      json: { email, password },
      anonymous: true,
    })) as Session | MfaChallenge;
    if (!isMfaChallenge(r)) this.#c.setSession(r);
    return r;
  }

  /** İkinci adım: `signIn`'in döndüğü token + uygulamadaki kod ya da bir kurtarma kodu. */
  async verifyMfa(mfaToken: string, code: string): Promise<Session> {
    const s = (await this.#c.request("/v1/auth/token", {
      method: "POST",
      query: new URLSearchParams({ grant_type: "mfa" }),
      json: { mfa_token: mfaToken, code },
      anonymous: true,
    })) as Session;
    this.#c.setSession(s);
    return s;
  }

  async mfaStatus(): Promise<MfaStatus> {
    return (await this.#c.request("/v1/auth/mfa")) as MfaStatus;
  }

  /** Yeni TOTP sırrı; `confirmTotp` ile onaylanana kadar girişi etkilemez. */
  async enrollTotp(): Promise<TotpEnrollment> {
    return (await this.#c.request("/v1/auth/mfa/totp", { method: "POST" })) as TotpEnrollment;
  }

  /** Kaydı onaylar; kurtarma kodları yalnızca bu yanıtta gelir. */
  async confirmTotp(code: string): Promise<string[]> {
    const r = (await this.#c.request("/v1/auth/mfa/totp/confirm", {
      method: "POST",
      json: { code },
    })) as { recovery_codes: string[] };
    return r.recovery_codes;
  }

  /** TOTP'yi kapatır; geçerli bir kod ya da kurtarma kodu ister. */
  async disableTotp(code: string): Promise<void> {
    await this.#c.request("/v1/auth/mfa/totp", { method: "DELETE", json: { code } });
  }

  /** Kullanıcının bu projedeki verisi (KVKK / GDPR); günde bir kez. */
  async exportMyData(): Promise<Record<string, unknown>> {
    return (await this.#c.request("/v1/auth/user/export", { method: "POST", json: {} })) as Record<
      string,
      unknown
    >;
  }

  /**
   * Hesabı ve kullanıcıya bağlı tüm satırları kalıcı olarak siler; parola ve (açıksa) TOTP /
   * kurtarma kodu ister. Başarılıysa oturum da silinir.
   */
  async deleteAccount(password: string, code?: string): Promise<void> {
    await this.#c.request("/v1/auth/user/forget", {
      method: "POST",
      json: code === undefined ? { password } : { password, code },
    });
    this.#c.setSession(null);
  }

  /** Yenileme token'ı tek kullanımlık; başarısızsa oturum silinir. */
  async refresh(): Promise<Session> {
    const cur = this.#c.session;
    if (!cur) throw new QalaError(401, "unauthorized", "oturum yok");
    try {
      const s = (await this.#c.request("/v1/auth/token", {
        method: "POST",
        query: new URLSearchParams({ grant_type: "refresh_token" }),
        json: { refresh_token: cur.refresh_token },
        anonymous: true,
      })) as Session;
      this.#c.setSession(s);
      return s;
    } catch (e) {
      if (e instanceof QalaError && e.status === 401) this.#c.setSession(null);
      throw e;
    }
  }

  async signOut(): Promise<void> {
    const cur = this.#c.session;
    this.#c.setSession(null);
    if (!cur) return;
    await this.#c.request("/v1/auth/logout", {
      method: "POST",
      json: { refresh_token: cur.refresh_token },
      anonymous: true,
    });
  }

  async user(): Promise<User> {
    return (await this.#c.request("/v1/auth/user")) as User;
  }
}

type Op = "eq" | "neq" | "gt" | "gte" | "lt" | "lte";

export interface WriteOptions {
  /** Ağ hatasında güvenle tekrar denemek için; aynı anahtarla gelen tekrar aynı yanıtı alır. */
  idempotencyKey?: string;
}

/** Bir tablo üzerindeki sorgu. Filtreler zincirlenir, `await` ile çalışır. */
export class Table<T> implements PromiseLike<T[]> {
  readonly #c: QalaClient;
  readonly #table: string;
  readonly #query = new URLSearchParams();
  #method = "GET";
  #body: unknown = undefined;
  #headers: Record<string, string> = {};

  constructor(c: QalaClient, table: string) {
    this.#c = c;
    this.#table = table;
  }

  select(): this {
    this.#method = "GET";
    return this;
  }

  /** Tek satır ekler; eklenen satırı döndürür. */
  insert(row: Partial<T>, opts: WriteOptions = {}): Promise<T> {
    return this.#c.request(this.#path(), {
      method: "POST",
      json: row,
      headers: idem(opts),
    }) as Promise<T>;
  }

  /**
   * pgvector benzerlik araması: `from("items").eq("category", "a").search("embedding", v, { k: 5 })`.
   * Önce eklenen filtreler uygulanır (sıra / sayfalama değil). Satırlarda aranan kolon yoktur,
   * `_distance` vardır; en yakın önce.
   */
  search(
    column: keyof T & string,
    vector: number[],
    opts: { k?: number; metric?: "cosine" | "l2" | "inner_product"; maxDistance?: number } = {},
  ): Promise<(Omit<T, typeof column> & { _distance: number })[]> {
    const filter: Record<string, string> = {};
    for (const [k, v] of this.#query) {
      if (k === "order" || k === "limit" || k === "offset" || k in filter) {
        return Promise.reject(new TypeError(`search ile ${k} kullanılamaz (yalnızca tek kolon filtresi)`));
      }
      filter[k] = v;
    }
    return this.#c.request(`${this.#path()}/search`, {
      method: "POST",
      json: {
        column,
        vector,
        ...(opts.k !== undefined && { k: opts.k }),
        ...(opts.metric && { metric: opts.metric }),
        ...(opts.maxDistance !== undefined && { max_distance: opts.maxDistance }),
        ...(Object.keys(filter).length > 0 && { filter }),
      },
    }) as Promise<(Omit<T, typeof column> & { _distance: number })[]>;
  }

  /** Filtreye uyan satırları değiştirir; filtreleri ardından ekleyin. */
  update(patch: Partial<T>, opts: WriteOptions = {}): this {
    this.#method = "PATCH";
    this.#body = patch;
    this.#headers = idem(opts);
    return this;
  }

  /** Filtreye uyan satırları siler; filtre zorunludur. */
  delete(opts: WriteOptions = {}): this {
    this.#method = "DELETE";
    this.#headers = idem(opts);
    return this;
  }

  eq(col: keyof T & string, v: Scalar): this {
    return this.#filter(col, "eq", v);
  }
  neq(col: keyof T & string, v: Scalar): this {
    return this.#filter(col, "neq", v);
  }
  gt(col: keyof T & string, v: Scalar): this {
    return this.#filter(col, "gt", v);
  }
  gte(col: keyof T & string, v: Scalar): this {
    return this.#filter(col, "gte", v);
  }
  lt(col: keyof T & string, v: Scalar): this {
    return this.#filter(col, "lt", v);
  }
  lte(col: keyof T & string, v: Scalar): this {
    return this.#filter(col, "lte", v);
  }
  /** `null` ise `is.null`, değilse `not.is.null`. */
  isNull(col: keyof T & string, yes = true): this {
    this.#query.append(col, yes ? "is.null" : "not.is.null");
    return this;
  }
  order(col: keyof T & string, opts: { desc?: boolean } = {}): this {
    this.#query.append("order", `${col}.${opts.desc ? "desc" : "asc"}`);
    return this;
  }
  limit(n: number): this {
    this.#query.set("limit", String(n));
    return this;
  }
  offset(n: number): this {
    this.#query.set("offset", String(n));
    return this;
  }

  then<A = T[], B = never>(
    ok?: ((v: T[]) => A | PromiseLike<A>) | null,
    fail?: ((e: unknown) => B | PromiseLike<B>) | null,
  ): Promise<A | B> {
    return this.#run().then(ok, fail);
  }

  async #run(): Promise<T[]> {
    if (this.#method === "DELETE" && ![...this.#query.keys()].some(isFilterKey)) {
      throw new TypeError("delete() filtre olmadan çalışmaz");
    }
    const out = await this.#c.request(this.#path(), {
      method: this.#method,
      query: this.#query,
      json: this.#body,
      headers: this.#headers,
    });
    return (out ?? []) as T[];
  }

  #filter(col: string, op: Op, v: Scalar): this {
    this.#query.append(col, `${op}.${v}`);
    return this;
  }

  #path(): string {
    return `/v1/rest/${encodeURIComponent(this.#table)}`;
  }
}

export type Scalar = string | number | boolean;

function isFilterKey(k: string): boolean {
  return k !== "order" && k !== "limit" && k !== "offset";
}

function idem(opts: WriteOptions): Record<string, string> {
  return opts.idempotencyKey ? { "idempotency-key": opts.idempotencyKey } : {};
}

export interface StoredObject {
  id: string;
  name: string;
  owner: string | null;
  size: number;
  content_type: string;
  created_at: string;
}

export class StorageApi {
  readonly #c: QalaClient;

  constructor(c: QalaClient) {
    this.#c = c;
  }

  /** Nesneyi yükler; aynı ad varsa `QalaError` (409). */
  async upload(
    bucket: string,
    name: string,
    body: Blob | ArrayBuffer | Uint8Array | string,
    opts: { contentType?: string } = {},
  ): Promise<StoredObject> {
    const type =
      opts.contentType ?? (body instanceof Blob && body.type ? body.type : "application/octet-stream");
    return (await this.#c.request(objectPath(bucket, name), {
      method: "PUT",
      body: body as BodyInit,
      headers: { "content-type": type },
    })) as StoredObject;
  }

  /** Nesnenin içeriği. */
  async download(bucket: string, name: string): Promise<Blob> {
    const res = (await this.#c.request(objectPath(bucket, name), { raw: true })) as Response;
    return res.blob();
  }

  async remove(bucket: string, name: string): Promise<void> {
    await this.#c.request(objectPath(bucket, name), { method: "DELETE" });
  }

  async list(
    bucket: string,
    opts: { prefix?: string; limit?: number; offset?: number } = {},
  ): Promise<StoredObject[]> {
    const q = new URLSearchParams();
    if (opts.prefix) q.set("prefix", opts.prefix);
    if (opts.limit !== undefined) q.set("limit", String(opts.limit));
    if (opts.offset !== undefined) q.set("offset", String(opts.offset));
    return (await this.#c.request(`/v1/storage/${encodeURIComponent(bucket)}`, { query: q })) as StoredObject[];
  }
}

function objectPath(bucket: string, name: string): string {
  const parts = name.split("/").map(encodeURIComponent).join("/");
  return `/v1/storage/${encodeURIComponent(bucket)}/${parts}`;
}

export interface ChangeEvent<T = Record<string, unknown>> {
  /** Günlük kimliği; yeniden bağlanırken kaldığı yer. */
  id: number;
  type: "insert" | "update" | "delete";
  /** Birincil anahtarın metin hâli. */
  pk: string;
  /** Satırın şimdiki hâli (RLS'in gösterdiği); silmede `null`. */
  record: T | null;
}

export interface SubscribeOptions {
  /** Bu kimlikten sonraki değişikliklerden başlar; yoksa yalnızca yeniler. */
  after?: number;
  /** Bağlantı koparsa yeniden denemeden önce bekleme (ms). */
  retryMs?: number;
  onError?: (e: unknown) => void;
}

export interface Subscription {
  close(): void;
}

/** Tablo değişikliklerini Server-Sent Events ile dinler (`fetch` akışı; başlıklar gönderilebilsin diye
 * `EventSource` kullanılmaz). Kopunca son olayın kimliğiyle kaldığı yerden devam eder. */
export class RealtimeApi {
  readonly #c: QalaClient;

  constructor(c: QalaClient) {
    this.#c = c;
  }

  subscribe<T = Record<string, unknown>>(
    table: string,
    onChange: (e: ChangeEvent<T>) => void,
    opts: SubscribeOptions = {},
  ): Subscription {
    const abort = new AbortController();
    let last = opts.after;
    const run = async () => {
      while (!abort.signal.aborted) {
        try {
          const headers: Record<string, string> = { accept: "text/event-stream" };
          if (last !== undefined) headers["last-event-id"] = String(last);
          const res = (await this.#c.request(`/v1/realtime/${encodeURIComponent(table)}`, {
            headers,
            raw: true,
            signal: abort.signal,
          })) as Response;
          for await (const ev of parseSse(res)) {
            const data = JSON.parse(ev.data) as { pk: string; record: T | null };
            last = Number(ev.id);
            onChange({ id: last, type: ev.event as ChangeEvent["type"], pk: data.pk, record: data.record });
          }
        } catch (e) {
          if (abort.signal.aborted) return;
          opts.onError?.(e);
          // Yetki ve tablo hataları kalıcıdır; yeniden denemek sonuç vermez.
          if (e instanceof QalaError && e.status >= 400 && e.status < 500 && e.status !== 429) return;
        }
        if (!abort.signal.aborted) await sleep(opts.retryMs ?? 1000);
      }
    };
    void run();
    return { close: () => abort.abort() };
  }
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** `text/event-stream` gövdesini olaylara böler; yorum ve id'siz bloklar atlanır. */
async function* parseSse(res: Response): AsyncGenerator<{ id: string; event: string; data: string }> {
  if (!res.body) return;
  const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
  let buf = "";
  for (;;) {
    const { value, done } = await reader.read();
    if (done) return;
    buf += value.replace(/\r\n/g, "\n");
    let end: number;
    while ((end = buf.indexOf("\n\n")) >= 0) {
      const block = buf.slice(0, end);
      buf = buf.slice(end + 2);
      let id = "";
      let event = "message";
      const data: string[] = [];
      for (const line of block.split("\n")) {
        const i = line.indexOf(":");
        if (i === 0) continue;
        const [k, v] = i < 0 ? [line, ""] : [line.slice(0, i), line.slice(i + 1).replace(/^ /, "")];
        if (k === "id") id = v;
        else if (k === "event") event = v;
        else if (k === "data") data.push(v);
      }
      if (id && data.length) yield { id, event, data: data.join("\n") };
    }
  }
}

/** Sunucunun verdiği tek kullanımlık form görevi. */
export interface FormChallenge {
  token: string;
  algorithm: "SHA-256";
  salt: string;
  challenge: string;
  maxnumber: number;
  min_wait_ms: number;
}

/** `sha256(salt || n) = challenge` olan `n`; bulunamazsa `null`. Tarayıcıda ve Node'da Web Crypto. */
export async function solveChallenge(c: Pick<FormChallenge, "salt" | "challenge" | "maxnumber">): Promise<number | null> {
  const enc = new TextEncoder();
  for (let n = 0; n <= c.maxnumber; n++) {
    const d = await crypto.subtle.digest("SHA-256", enc.encode(c.salt + n));
    let hex = "";
    for (const b of new Uint8Array(d)) hex += b.toString(16).padStart(2, "0");
    if (hex === c.challenge) return n;
  }
  return null;
}

/**
 * Herkese açık formlar. Görevi sayfa açılırken almak (`prepare`) gönderimi hızlandırır:
 * sunucu görevden 3 saniye önce gelen gönderimi spam sayar, `submit` gerekirse bekler.
 */
export class FormsApi {
  readonly #c: QalaClient;
  readonly #ready = new Map<string, Promise<{ c: FormChallenge; n: number | null; at: number }>>();

  constructor(c: QalaClient) {
    this.#c = c;
  }

  /** Görevi alır ve arka planda çözer. */
  prepare(form: string): void {
    if (this.#ready.has(form)) return;
    const p = (async () => {
      const at = Date.now();
      const c = (await this.#c.request(`/v1/forms/${encodeURIComponent(form)}/challenge`, {
        anonymous: true,
      })) as FormChallenge;
      return { c, n: await solveChallenge(c), at };
    })();
    p.catch(() => this.#ready.delete(form));
    this.#ready.set(form, p);
  }

  /** Gönderir; kimliği döner. Hatalı alan `QalaError` (400) ile gelir. */
  async submit(form: string, data: Record<string, unknown>): Promise<{ id: string }> {
    this.prepare(form);
    const ready = this.#ready.get(form)!;
    this.#ready.delete(form);
    const { c, n, at } = await ready;
    if (n === null) throw new QalaError(400, "invalid_input", "form görevi çözülemedi");
    const wait = at + c.min_wait_ms - Date.now();
    if (wait > 0) await new Promise((r) => setTimeout(r, wait));
    return (await this.#c.request(`/v1/forms/${encodeURIComponent(form)}`, {
      method: "POST",
      anonymous: true,
      json: { token: c.token, number: n, data },
    })) as { id: string };
  }
}
