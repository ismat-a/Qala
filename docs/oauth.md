# OAuth ile giriş

Kullanıcılar GitHub, Google ya da kendi OpenID Connect sağlayıcınızla (Keycloak, Authentik, Zitadel …)
giriş yapabilir. Akış OAuth 2.0 authorization code + PKCE (S256) ve tek kullanımlık `state`'tir.
Sağlayıcının verdiği token'lar saklanmaz; Qala yalnızca kullanıcı kimliğini (`sub` / GitHub `id`) ve
doğrulanmış e-postayı okur, sonra kendi oturumunu açar.

## Kurulum

1. Sunucuya dışarıdan görünen kök adresini verin: `QALA_PUBLIC_URL=https://api.ornek.com`. Bu yoksa
   OAuth uçları `404` döner.
2. Projenin CORS listesine uygulamanızın origin'ini ekleyin. Giriş sonrası dönülecek adres
   (`redirect_to`) yalnızca bu origin'lerden biri olabilir.
3. Sağlayıcının konsolunda bir OAuth uygulaması açın ve dönüş (callback) adresini yazın:

   ```
   {QALA_PUBLIC_URL}/p/{proje}/v1/auth/oauth/{ad}/callback
   ```

4. İstemci sırrını bir dosyaya koyup sağlayıcıyı ekleyin (sır komut satırına yazılmaz, zarf
   şifrelemesiyle saklanır, ana anahtar rotasyonunda yeniden sarılır):

   ```sh
   qala auth oauth set 42 github --kind github --client-id Iv1.abc --client-secret-file ./github.secret
   qala auth oauth set 42 google --kind google --client-id 123.apps.googleusercontent.com --client-secret-file ./google.secret
   qala auth oauth set 42 sirket --kind oidc --client-id qala \
     --authorize-url https://sso.sirket.com/realms/x/protocol/openid-connect/auth \
     --token-url https://sso.sirket.com/realms/x/protocol/openid-connect/token \
     --userinfo-url https://sso.sirket.com/realms/x/protocol/openid-connect/userinfo \
     --client-secret-file ./sso.secret
   qala auth oauth list 42
   qala auth oauth disable 42 github   # enable / rm
   ```

   `--scopes "openid email"` ile kapsamlar değiştirilebilir. Varsayılanlar: GitHub `read:user user:email`,
   Google ve OIDC `openid email`.

### Gerçek anahtar gerektiren kısım

Testler yerelde çalışan sahte bir OIDC sağlayıcısıyla yapılır; GitHub ve Google için gerçek istemci
kimliği ve sırrı sizin hesabınızdan alınır:

- **GitHub:** Settings → Developer settings → OAuth Apps → New OAuth App. "Authorization callback URL"
  yukarıdaki adres. Client secret'i oluşturup dosyaya kaydedin. E-posta `/user/emails`'ten okunur;
  yalnızca birincil ve doğrulanmış adres kabul edilir.
- **Google:** Google Cloud Console → APIs & Services → Credentials → OAuth client ID (Web application).
  "Authorized redirect URIs" yukarıdaki adres. OAuth consent screen'de `email` kapsamı.
- **OIDC:** sağlayıcınızda confidential client, standard flow, PKCE S256; userinfo yanıtında `sub`,
  `email` ve `email_verified` olmalı.

## Akış (istemci)

```
GET /p/{id}/v1/auth/oauth                         → {"providers": ["github", ...]}  (apikey başlığı)
GET /p/{id}/v1/auth/oauth/{ad}?apikey=<pk>&redirect_to=https://uygulama.com/giris
    → 302 sağlayıcı → 302 Qala dönüş ucu
    → 302 https://uygulama.com/giris?qala_code=...   (ya da ?error=...)
POST /p/{id}/v1/auth/token?grant_type=oauth_code  {"code": "<qala_code>"}
    → oturum (TOTP açıksa ikinci adım; parola girişiyle aynı)
```

Tarayıcı yönlendirmesi başlık taşıyamadığı için yayımlanabilir anahtar (`pk`) sorgu dizesinde verilir.
`qala_code` 2 dakika geçerlidir ve bir kez kullanılır; oturum token'ları hiçbir zaman adres çubuğuna
yazılmaz. Giriş isteği (`state`) 10 dakika geçerlidir ve tek kullanımlıktır.

`error` değerleri: `access_denied` (kullanıcı sağlayıcıda reddetti), `provider_error` (kod değişimi ya da
kullanıcı okuma başarısız), `email_not_verified` (sağlayıcı doğrulanmış e-posta vermedi), `email_taken`
(bu e-postayla başka yoldan açılmış hesap var), `invalid_request`, `server_error`.

## Güvenlik kararları

- **Otomatik hesap bağlama yok.** Qala parolalı kayıtta e-postayı doğrulamıyor; bu yüzden aynı e-postalı
  parolalı hesap varsa OAuth girişi `email_taken` ile durur. Aksi halde biri kurbanın e-postasıyla
  önceden parolalı hesap açıp sonra OAuth girişini ele geçirebilirdi (pre-account takeover). Tasarımdaki
  "yalnızca doğrulanmış e-postayla bağlama" kuralının daha sıkı hali; e-posta doğrulaması gelince
  bağlama açılabilir.
- Kimlik `(sağlayıcı adı, sub)` ile eşlenir (`auth.identities`); e-posta değişse de aynı kullanıcı.
  Sağlayıcıyı silip aynı adla eklemek eski kimlikleri korur, farklı adla eklemek yeni hesaplar açar.
- Yalnızca sağlayıcının doğruladığı e-posta kabul edilir.
- `redirect_to` origin'i projenin CORS listesinde olmalı (açık yönlendirme yok); `javascript:` ve
  kullanıcı bilgili adresler reddedilir. Yönlendirme yanıtları `Cache-Control: no-store` ve
  `Referrer-Policy: no-referrer` taşır.
- Sağlayıcıya giden tüm istekler webhook'larla aynı SSRF korumalı istemciden geçer (özel ağ adresleri
  reddedilir, süre ve boyut sınırı).
- OAuth ile açılan hesabın parolası rastgele ve kimseye verilmez; bu hesapla parola girişi yapılamaz.
- Başlatma ucu, token ucuyla aynı IP başına istek sınırına tabidir.

## Tasarımdan sapmalar ve kalanlar

- `id_token` doğrulanmıyor, kullanıcı userinfo'dan access token ile okunuyor; bu yüzden `nonce` yok
  (kod değişimi PKCE ve istemci sırrıyla bağlı). Bu, kodun sağlayıcının token ucuna doğrudan TLS ile
  gitmesine dayanır.
- Kalan: oturum açıkken hesaba ikinci sağlayıcı bağlama, Apple ile giriş (`client_secret` JWT'si),
  SDK yardımcısı, DPoP, `auth.identities`'in yedek / kopya / dışa aktarmaya alınması, OAuth hesabının
  kendini silmesi (`forget` parola istiyor; yönetici silmesi çalışır), OIDC discovery (adresler elle).
