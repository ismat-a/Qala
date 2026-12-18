// Qala client (Phase 4, first slice). No dependencies: only `fetch`.
// Runs in Node without a build step (type stripping, Node 22.18+), so only erasable TypeScript
// syntax is used (no enums, namespaces or parameter properties).
//
// Keys: in the browser use only a publishable (`qala_pk_...`) key. A secret (`qala_sk_...`) key
// bypasses RLS; use it only on the server, read from an environment variable.

export type Fetch = typeof fetch;

export interface ClientOptions {
  /** The Qala server, e.g. `https://api.example.com`. */
  url: string;
  /** Project ID. */
  project: number;
  /** API key. */
  key: string;
  /** For tests and custom environments. */
  fetch?: Fetch;
  /** Called when the session changes (to persist it); `null` on sign-out. */
  onSession?: (session: Session | null) => void;
  /** A previously saved session. */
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
  /** Expiry computed by the client (unix ms). */
  expires_at?: number;
}

/** Password correct, waiting for the second step (TOTP or recovery code): `auth.verifyMfa`. */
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

/** Pending TOTP enrollment: show `uri` as a QR code, `secret` is for manual entry. */
export interface TotpEnrollment {
  secret: string;
  uri: string;
}

/** The server's error body `{error: {code, message, request_id}}`. */
/** An open session of the signed-in user (`auth.sessions()`). */
export interface SessionInfo {
  id: string;
  started_at: string;
  last_refreshed_at: string | null;
  expires_at: string;
}

/** A registered passkey (`auth.passkeys()`). */
export interface PasskeyInfo {
  id: string;
  name: string | null;
  backed_up: boolean;
  created_at: string;
  last_used_at: string | null;
}

/** A credential returned by WebAuthn; the browser's `PublicKeyCredential` fits. */
export interface WebAuthnCredential {
  toJSON(): unknown;
}

/**
 * The WebAuthn ceremonies. In a browser the default uses `navigator.credentials` with
 * `PublicKeyCredential.parse*OptionsFromJSON`; pass your own for other environments and tests.
 */
export interface WebAuthn {
  get(options: unknown): Promise<WebAuthnCredential>;
  create(options: unknown): Promise<WebAuthnCredential>;
}

interface PasskeyOptions {
  challenge_id: string;
  options: unknown;
}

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

/** The access token is refreshed this long before it expires. */
const REFRESH_MARGIN_MS = 30_000;

type Body = BodyInit | null | undefined;

interface RequestOptions {
  method?: string;
  query?: URLSearchParams;
  json?: unknown;
  body?: Body;
  headers?: Record<string, string>;
  /** No session token is added (auth endpoints). */
  anonymous?: boolean;
  /** Return the raw response body. */
  raw?: boolean;
  signal?: AbortSignal;
}

export class QalaClient {
  readonly auth: AuthApi;
  readonly storage: StorageApi;
  readonly realtime: RealtimeApi;
  readonly forms: FormsApi;
  readonly #url: string;
  readonly #origin: string;
  readonly #key: string;
  readonly #fetch: Fetch;
  readonly #onSession: ((s: Session | null) => void) | undefined;
  #session: Session | null;
  #refreshing: Promise<Session> | null = null;

  constructor(opts: ClientOptions) {
    if (!Number.isInteger(opts.project) || opts.project <= 0) {
      throw new TypeError("project must be a positive integer");
    }
    this.#origin = opts.url.replace(/\/+$/, "");
    this.#url = `${this.#origin}/p/${opts.project}`;
    this.#key = opts.key;
    this.#fetch = opts.fetch ?? globalThis.fetch.bind(globalThis);
    this.#onSession = opts.onSession;
    this.#session = opts.session ?? null;
    this.auth = new AuthApi(this);
    this.storage = new StorageApi(this);
    this.realtime = new RealtimeApi(this);
    this.forms = new FormsApi(this);
  }

  /** Calls a WASM plugin endpoint (`POST /v1/fn/{name}`) with an optional JSON body. */
  async fn<T = unknown>(name: string, body?: unknown, opts: { signal?: AbortSignal } = {}): Promise<T> {
    return (await this.request(`/v1/fn/${encodeURIComponent(name)}`, {
      method: "POST",
      json: body ?? null,
      signal: opts.signal,
    })) as T;
  }

  /** @internal Absolute URL of a project endpoint, with the API key in the query (for redirects). */
  urlWithKey(path: string, query: Record<string, string> = {}): string {
    const q = new URLSearchParams({ apikey: this.#key, ...query });
    return `${this.#url}${path}?${q}`;
  }

  /** @internal A server-relative path (`/p/1/...`) as an absolute URL. */
  absolute(path: string): string {
    return `${this.#origin}${path.startsWith("/") ? "" : "/"}${path}`;
  }

  /** Data API query: `client.from("notes").select().eq("id", 1)`. */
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

  /** @internal Refreshes if about to expire; only one refresh at a time. */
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
    // If the server rejected the token (e.g. clock skew), refresh once and retry.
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
    // Body is not JSON (e.g. a timeout); the status code is enough.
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

  /** If the user has TOTP enabled, returns an `MfaChallenge` instead of a session (`isMfaChallenge`). */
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

  /** Second step: the token returned by `signIn` + the code from the app or a recovery code. */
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

  async requestEmailVerification(): Promise<void> {
    await this.#c.request("/v1/auth/email/verification/request", { method: "POST" });
  }

  async verifyEmail(code: string): Promise<void> {
    await this.#c.request("/v1/auth/email/verification", { method: "POST", json: { code } });
  }

  async emailVerified(): Promise<boolean> {
    const status = await this.#c.request("/v1/auth/email/verification") as { verified: boolean };
    return status.verified;
  }

  /** Accepted even for unknown or unverified addresses. */
  async requestPasswordReset(email: string): Promise<void> {
    await this.#c.request("/v1/auth/email/recovery/request", {
      method: "POST", json: { email }, anonymous: true,
    });
  }

  /** Enter the email code and, if enrolled, a TOTP or recovery code. Sign in again after success. */
  async resetPassword(email: string, code: string, password: string, mfa?: string): Promise<void> {
    await this.#c.request("/v1/auth/email/recovery", {
      method: "POST", json: { email, code, password, mfa }, anonymous: true,
    });
    this.#c.setSession(null);
  }

  async mfaStatus(): Promise<MfaStatus> {
    return (await this.#c.request("/v1/auth/mfa")) as MfaStatus;
  }

  /** New TOTP secret; does not affect sign-in until confirmed with `confirmTotp`. */
  async enrollTotp(): Promise<TotpEnrollment> {
    return (await this.#c.request("/v1/auth/mfa/totp", { method: "POST" })) as TotpEnrollment;
  }

  /** Confirms enrollment; recovery codes are returned only in this response. */
  async confirmTotp(code: string): Promise<string[]> {
    const r = (await this.#c.request("/v1/auth/mfa/totp/confirm", {
      method: "POST",
      json: { code },
    })) as { recovery_codes: string[] };
    return r.recovery_codes;
  }

  /** Disables TOTP; requires a valid code or a recovery code. */
  async disableTotp(code: string): Promise<void> {
    await this.#c.request("/v1/auth/mfa/totp", { method: "DELETE", json: { code } });
  }

  /** The user's data in this project (KVKK / GDPR); once per day. */
  async exportMyData(): Promise<Record<string, unknown>> {
    return (await this.#c.request("/v1/auth/user/export", { method: "POST", json: {} })) as Record<
      string,
      unknown
    >;
  }

  /**
   * Permanently deletes the account and all rows linked to the user; requires the password and
   * (if enabled) a TOTP / recovery code. On success the session is cleared too.
   */
  async deleteAccount(password: string, code?: string): Promise<void> {
    await this.#c.request("/v1/auth/user/forget", {
      method: "POST",
      json: code === undefined ? { password } : { password, code },
    });
    this.#c.setSession(null);
  }

  /** The refresh token is single use; on failure the session is cleared. */
  async refresh(): Promise<Session> {
    const cur = this.#c.session;
    if (!cur) throw new QalaError(401, "unauthorized", "no session");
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

  /** The signed-in user's open sessions. */
  async sessions(): Promise<SessionInfo[]> {
    return (await this.#c.request("/v1/auth/sessions")) as SessionInfo[];
  }

  /** Ends one session (e.g. a lost device); its access token still lives until it expires. */
  async revokeSession(id: string): Promise<void> {
    await this.#c.request(`/v1/auth/sessions/${encodeURIComponent(id)}`, { method: "DELETE" });
  }

  /** Names of the OAuth providers enabled for the project. */
  async oauthProviders(): Promise<string[]> {
    const r = (await this.#c.request("/v1/auth/oauth", { anonymous: true })) as { providers: string[] };
    return r.providers;
  }

  /**
   * Where to send the browser to sign in with an OAuth provider. The provider returns to
   * `redirectTo?qala_code=…` (its origin must be in the project's CORS list); then call
   * `exchangeOAuthCode` with that code.
   */
  oauthUrl(provider: string, redirectTo: string): string {
    return this.#c.urlWithKey(`/v1/auth/oauth/${encodeURIComponent(provider)}`, { redirect_to: redirectTo });
  }

  /** Exchanges the single-use `qala_code` (valid 2 minutes) for a session, or an MFA challenge. */
  async exchangeOAuthCode(code: string): Promise<Session | MfaChallenge> {
    const r = (await this.#c.request("/v1/auth/token", {
      method: "POST",
      query: new URLSearchParams({ grant_type: "oauth_code" }),
      json: { code },
      anonymous: true,
    })) as Session | MfaChallenge;
    if (!isMfaChallenge(r)) this.#c.setSession(r);
    return r;
  }

  /** Signs in with a passkey; no email is asked. */
  async signInWithPasskey(webauthn: WebAuthn = browserWebAuthn()): Promise<Session> {
    const o = (await this.#c.request("/v1/auth/passkeys/login/options", {
      method: "POST",
      anonymous: true,
    })) as PasskeyOptions;
    const credential = (await webauthn.get(o.options)).toJSON();
    const s = (await this.#c.request("/v1/auth/passkeys/login", {
      method: "POST",
      json: { challenge_id: o.challenge_id, credential },
      anonymous: true,
    })) as Session;
    this.#c.setSession(s);
    return s;
  }

  /** Registers a passkey for the signed-in user; returns its id. */
  async registerPasskey(name?: string, webauthn: WebAuthn = browserWebAuthn()): Promise<string> {
    const o = (await this.#c.request("/v1/auth/passkeys/register/options", { method: "POST" })) as PasskeyOptions;
    const credential = (await webauthn.create(o.options)).toJSON();
    const r = (await this.#c.request("/v1/auth/passkeys/register", {
      method: "POST",
      json: { challenge_id: o.challenge_id, credential, ...(name === undefined ? {} : { name }) },
    })) as { id: string };
    return r.id;
  }

  async passkeys(): Promise<PasskeyInfo[]> {
    return (await this.#c.request("/v1/auth/passkeys")) as PasskeyInfo[];
  }

  async removePasskey(id: string): Promise<void> {
    await this.#c.request(`/v1/auth/passkeys/${encodeURIComponent(id)}`, { method: "DELETE" });
  }
}

interface BrowserCredentials {
  get(o: { publicKey: unknown }): Promise<WebAuthnCredential | null>;
  create(o: { publicKey: unknown }): Promise<WebAuthnCredential | null>;
}

interface BrowserPublicKeyCredential {
  parseRequestOptionsFromJSON(o: unknown): unknown;
  parseCreationOptionsFromJSON(o: unknown): unknown;
}

/** The browser's WebAuthn, or an error that says passkeys are not available here. */
function browserWebAuthn(): WebAuthn {
  const g = globalThis as { PublicKeyCredential?: BrowserPublicKeyCredential; navigator?: { credentials?: BrowserCredentials } };
  const pkc = g.PublicKeyCredential;
  const creds = g.navigator?.credentials;
  const unsupported = () =>
    new QalaError(0, "passkeys_unsupported", "this environment has no WebAuthn with JSON options support");
  if (!pkc?.parseRequestOptionsFromJSON || !creds) {
    return { get: () => Promise.reject(unsupported()), create: () => Promise.reject(unsupported()) };
  }
  const need = (c: WebAuthnCredential | null) => {
    if (!c) throw new QalaError(0, "passkey_cancelled", "no credential was returned");
    return c;
  };
  return {
    get: async (o) => need(await creds.get({ publicKey: pkc.parseRequestOptionsFromJSON(o) })),
    create: async (o) => need(await creds.create({ publicKey: pkc.parseCreationOptionsFromJSON(o) })),
  };
}

type Op = "eq" | "neq" | "gt" | "gte" | "lt" | "lte";

export interface WriteOptions {
  /** For safe retries after a network error; a repeat with the same key gets the same response. */
  idempotencyKey?: string;
}

/** A query on a table. Filters are chained; it runs on `await`. */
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

  /**
   * Reads rows. Without `columns` every column comes back. `columns` shapes the rows (Data API
   * `select=`): `"id,title:name"`, related tables through foreign keys (`"id,author:authors(name)"`
   * for one row, `"comments(body)"` for a list) and, on tables that allow it, aggregates grouped by
   * the plain columns (`"status,count()"`, `"amount.sum()"`). Type the result with `from<Row>()`.
   */
  select(columns?: string | string[]): this {
    this.#method = "GET";
    const list = Array.isArray(columns) ? columns.join(",") : columns;
    if (list === undefined || list.trim() === "") this.#query.delete("select");
    else this.#query.set("select", list.replace(/\s+/g, ""));
    return this;
  }

  /** Inserts a single row; returns the inserted row. */
  insert(row: Partial<T>, opts: WriteOptions = {}): Promise<T> {
    return this.#c.request(this.#path(), {
      method: "POST",
      json: row,
      headers: idem(opts),
    }) as Promise<T>;
  }

  /**
   * pgvector similarity search: `from("items").eq("category", "a").search("embedding", v, { k: 5 })`.
   * Filters added before are applied (ordering / paging are not). Rows do not include the searched
   * column but have `_distance`; nearest first.
   */
  search(
    column: keyof T & string,
    vector: number[],
    opts: { k?: number; metric?: "cosine" | "l2" | "inner_product"; maxDistance?: number } = {},
  ): Promise<(Omit<T, typeof column> & { _distance: number })[]> {
    const filter: Record<string, string> = {};
    for (const [k, v] of this.#query) {
      if (!isFilterKey(k) || k in filter) {
        return Promise.reject(new TypeError(`${k} cannot be used with search (single-column filters only)`));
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

  /** Updates the rows that match the filter; add the filters afterwards. */
  update(patch: Partial<T>, opts: WriteOptions = {}): this {
    this.#method = "PATCH";
    this.#body = patch;
    this.#headers = idem(opts);
    return this;
  }

  /** Deletes the rows that match the filter; a filter is required. */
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
  /** `is.null` if `null`, otherwise `not.is.null`. */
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
      throw new TypeError("delete() does not run without a filter");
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
  return k !== "order" && k !== "limit" && k !== "offset" && k !== "select";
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

export interface SignedUrl {
  /** Absolute URL; anyone with it can read the object until `expiresAt`. */
  url: string;
  /** ISO 8601. */
  expiresAt: string;
}

export class StorageApi {
  readonly #c: QalaClient;

  constructor(c: QalaClient) {
    this.#c = c;
  }

  /** Uploads the object; `QalaError` (409) if the name already exists. */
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

  /** The object's content. */
  async download(bucket: string, name: string): Promise<Blob> {
    const res = (await this.#c.request(objectPath(bucket, name), { raw: true })) as Response;
    return res.blob();
  }

  /**
   * A link that reads the object without a key until it expires (default 1 hour, at most 7 days).
   * Only a caller who can read the object gets one. The link stops working after a delete or a new
   * upload under the same name.
   */
  async createSignedUrl(
    bucket: string,
    name: string,
    opts: { expiresIn?: number } = {},
  ): Promise<SignedUrl> {
    const r = (await this.#c.request(objectPath(bucket, name).replace("/v1/storage/", "/v1/storage-url/"), {
      method: "POST",
      json: opts.expiresIn === undefined ? {} : { expires_in: opts.expiresIn },
    })) as { url: string; expires_at: string };
    return { url: this.#c.absolute(r.url), expiresAt: r.expires_at };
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
  /** Log ID; where to resume when reconnecting. */
  id: number;
  type: "insert" | "update" | "delete";
  /** The primary key as text. */
  pk: string;
  /** The row's current state (as RLS shows it); `null` on delete. */
  record: T | null;
}

export interface SubscribeOptions {
  /** Start from the changes after this ID; otherwise only new ones. */
  after?: number;
  /** Only these event types reach `onChange` (the position still advances past the others). */
  events?: ChangeEvent["type"][];
  /** First wait before reconnecting after an error (ms, default 1000); doubles up to `maxRetryMs`. */
  retryMs?: number;
  /** Longest wait between reconnects (ms, default 30000). */
  maxRetryMs?: number;
  onError?: (e: unknown) => void;
  /** Connection state changes. */
  onStatus?: (s: SubscriptionStatus) => void;
}

/**
 * `connecting`: opening the stream; `open`: receiving; `reconnecting`: waiting to reconnect after
 * an error; `closed`: stopped by `close()` or by an error that retrying cannot fix (4xx).
 */
export type SubscriptionStatus = "connecting" | "open" | "reconnecting" | "closed";

export interface Subscription {
  close(): void;
  /** The last event ID seen; pass it as `after` to continue elsewhere. */
  readonly lastEventId: number | undefined;
  readonly status: SubscriptionStatus;
  /** Resolves when the subscription stops (after `close()` or a permanent error). */
  readonly closed: Promise<void>;
}

/** Listens for table changes over Server-Sent Events (a `fetch` stream; `EventSource` is not used
 * so that headers can be sent). The server ends each stream after a few minutes and the client
 * reconnects at once; after an error it waits with exponential backoff (and `Retry-After` when the
 * server sends it). Either way it resumes from the last event's ID, so no change is missed. */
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
    let status: SubscriptionStatus = "connecting";
    const set = (s: SubscriptionStatus) => {
      if (s === status) return;
      status = s;
      opts.onStatus?.(s);
    };
    const base = opts.retryMs ?? 1000;
    const max = Math.max(opts.maxRetryMs ?? 30_000, base);
    const run = async () => {
      let failures = 0;
      opts.onStatus?.("connecting");
      while (!abort.signal.aborted) {
        let wait = 0;
        try {
          const headers: Record<string, string> = { accept: "text/event-stream" };
          if (last !== undefined) headers["last-event-id"] = String(last);
          const res = (await this.#c.request(`/v1/realtime/${encodeURIComponent(table)}`, {
            headers,
            raw: true,
            signal: abort.signal,
          })) as Response;
          set("open");
          failures = 0;
          const opened = Date.now();
          for await (const ev of parseSse(res)) {
            const data = JSON.parse(ev.data) as { pk: string; record: T | null };
            last = Number(ev.id);
            const type = ev.event as ChangeEvent["type"];
            if (opts.events && !opts.events.includes(type)) continue;
            onChange({ id: last, type, pk: data.pk, record: data.record });
          }
          // The server closes each stream after a while: reconnect at once, unless it closed
          // right away (then wait, so a misbehaving proxy does not cause a request loop).
          if (Date.now() - opened < 1000) wait = base;
        } catch (e) {
          if (abort.signal.aborted) break;
          opts.onError?.(e);
          // Permission and table errors are permanent; retrying does not help.
          if (e instanceof QalaError && e.status >= 400 && e.status < 500 && e.status !== 429) break;
          failures += 1;
          wait = Math.min(max, base * 2 ** (failures - 1));
          wait = Math.round(wait / 2 + Math.random() * (wait / 2));
          if (e instanceof QalaError && e.retryAfter !== undefined && Number.isFinite(e.retryAfter)) {
            wait = Math.max(wait, e.retryAfter * 1000);
          }
          set("reconnecting");
        }
        if (abort.signal.aborted) break;
        if (wait > 0) await sleep(wait, abort.signal);
        if (!abort.signal.aborted) set("connecting");
      }
      set("closed");
    };
    const closed = run();
    return {
      close: () => abort.abort(),
      get lastEventId() {
        return last;
      },
      get status() {
        return status;
      },
      closed,
    };
  }

  /**
   * The same stream as an async iterator: `for await (const e of qala.realtime.changes("notes"))`.
   * Leaving the loop (or `signal`) closes it; a permanent error ends it by throwing.
   */
  async *changes<T = Record<string, unknown>>(
    table: string,
    opts: Omit<SubscribeOptions, "onError"> & { signal?: AbortSignal } = {},
  ): AsyncGenerator<ChangeEvent<T>> {
    const queue: ChangeEvent<T>[] = [];
    let wake: (() => void) | null = null;
    let failure: unknown = undefined;
    const notify = () => {
      wake?.();
      wake = null;
    };
    const sub = this.subscribe<T>(
      table,
      (e) => {
        queue.push(e);
        notify();
      },
      {
        ...opts,
        onError: (e) => {
          if (e instanceof QalaError && e.status >= 400 && e.status < 500 && e.status !== 429) failure = e;
        },
      },
    );
    let done = false;
    void sub.closed.then(() => {
      done = true;
      notify();
    });
    const stop = () => sub.close();
    opts.signal?.addEventListener("abort", stop, { once: true });
    try {
      for (;;) {
        const next = queue.shift();
        if (next) {
          yield next;
          continue;
        }
        if (done) break;
        await new Promise<void>((r) => {
          wake = r;
        });
      }
      if (failure !== undefined && !opts.signal?.aborted) throw failure;
    } finally {
      opts.signal?.removeEventListener("abort", stop);
      sub.close();
    }
  }
}

const sleep = (ms: number, signal?: AbortSignal) =>
  new Promise<void>((r) => {
    const t = setTimeout(done, ms);
    function done() {
      clearTimeout(t);
      signal?.removeEventListener("abort", done);
      r();
    }
    signal?.addEventListener("abort", done, { once: true });
  });

/** Splits a `text/event-stream` body into events; comments and blocks without an id are skipped. */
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

/** A single-use form challenge issued by the server. */
export interface FormChallenge {
  token: string;
  algorithm: "SHA-256";
  salt: string;
  challenge: string;
  maxnumber: number;
  min_wait_ms: number;
}

/** The `n` with `sha256(salt || n) = challenge`; `null` if none. Uses Web Crypto in browser and Node. */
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
 * Public forms. Fetching the challenge when the page opens (`prepare`) speeds up submission:
 * the server treats a submission less than 3 seconds after the challenge as spam, and `submit`
 * waits if needed.
 */
export class FormsApi {
  readonly #c: QalaClient;
  readonly #ready = new Map<string, Promise<{ c: FormChallenge; n: number | null; at: number }>>();

  constructor(c: QalaClient) {
    this.#c = c;
  }

  /** Fetches the challenge and solves it in the background. */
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

  /** Submits; returns the ID. An invalid field comes back as `QalaError` (400). */
  async submit(form: string, data: Record<string, unknown>): Promise<{ id: string }> {
    this.prepare(form);
    const ready = this.#ready.get(form)!;
    this.#ready.delete(form);
    const { c, n, at } = await ready;
    if (n === null) throw new QalaError(400, "invalid_input", "could not solve the form challenge");
    const wait = at + c.min_wait_ms - Date.now();
    if (wait > 0) await new Promise((r) => setTimeout(r, wait));
    return (await this.#c.request(`/v1/forms/${encodeURIComponent(form)}`, {
      method: "POST",
      anonymous: true,
      json: { token: c.token, number: n, data },
    })) as { id: string };
  }
}
