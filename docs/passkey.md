# Passkey (WebAuthn) girişi

Kullanıcı parola yerine cihazındaki passkey ile (Touch ID, Windows Hello, telefon, güvenlik anahtarı) girer.
Qala doğrulamayı kendisi yapar (`crates/qala-webauthn`); dış servis ya da anahtar gerekmez.

## Açma

Passkey proje başına açılır. RP kimliği uygulamanızın alan adıdır, origin'ler giriş sayfasının açıldığı adreslerdir:

```sh
qala project passkeys 3 --rp-id ornek.com --origin https://app.ornek.com --origin https://ornek.com
qala project passkeys 3 --off
```

- Origin `https://` olmalı (yalnızca `localhost` için `http://`) ve RP kimliğinin kendisi ya da alt alanı olmalı.
- RP kimliği sonradan değişirse eski passkey'ler çalışmaz (tarayıcı onları başka siteye ait sayar).
- Ayarsız projede bütün passkey uçları `422` döner.

## Uçlar

| Uç | Açıklama |
|---|---|
| `POST /p/{id}/v1/auth/passkeys/register/options` | Bearer → `{challenge_id, options}`; `options` tarayıcıda `PublicKeyCredential.parseCreationOptionsFromJSON` ile kullanılır |
| `POST /p/{id}/v1/auth/passkeys/register` | Bearer, `{challenge_id, credential, name?}` (`credential`: `navigator.credentials.create()` sonucunun `toJSON()`'u) → 201 `{id}` |
| `GET /p/{id}/v1/auth/passkeys` | Bearer → `[{id, name, backed_up, created_at, last_used_at}]` |
| `DELETE /p/{id}/v1/auth/passkeys/{passkey}` | Bearer → 204 |
| `POST /p/{id}/v1/auth/passkeys/login/options` | `apikey` → `{challenge_id, options}` (`parseRequestOptionsFromJSON`); e-posta sorulmaz |
| `POST /p/{id}/v1/auth/passkeys/login` | `apikey`, `{challenge_id, credential}` → oturum (parola girişiyle aynı biçim) |

Tarayıcı tarafı:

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

## Güvenlik kararları

- **Kullanıcı doğrulaması zorunlu (UV).** Passkey "sahip olunan + bilinen/olunan" iki etkeni birlikte verir;
  bu yüzden TOTP açık kullanıcı passkey ile ikinci adım istenmeden girer.
- **Görevler tek kullanımlık, 5 dakikalık**, meta'da tutulur; kayıt görevi kullanıcıya bağlıdır.
- **Keşfedilebilir anahtar** (`residentKey: required`): giriş e-posta sormaz, kullanıcı tanımlayıcısı (rastgele
  kullanıcı kimliği) cihazdan gelir ve kayıtlı sahiple karşılaştırılır.
- **İmza sayacı geriye giderse** (kopyalanmış anahtar işareti) giriş reddedilir; sayaç eşzamanlı girişlerde
  yalnızca ileri yazılır.
- Desteklenen algoritmalar: ES256, EdDSA, RS256 (en az 2048 bit). Attestation istenmez (`none`).
- Kullanıcı başına en çok 20 passkey. Çıkış ve parola değişikliği passkey'i silmez; yeni oturumlar güncel
  `token_version` ile açılır.
- Kullanıcı unutulunca (`/auth/user/forget`, admin silme) passkey'leri ve bekleyen görevleri de silinir.

## Kurulum notu

Meta 0015 iki tablo ekler. Ayrık roller kullanıyorsanız `qala migrate`'ten sonra:

```sql
GRANT SELECT, INSERT, UPDATE, DELETE ON passkeys, webauthn_challenges TO qala_app;
```

## Kalan

- Attestation doğrulaması ve AAGUID izin listesi (kurumsal cihaz kısıtı).
- Koşullu arayüz (`mediation: "conditional"`) ve SDK yardımcıları; şimdilik yukarıdaki birkaç satır yeterli.
- Access token'da `amr: ["pop", "hwk"]` iddiası (TOTP'deki `aal` / `amr` açığıyla birlikte).
- Passkey ile hesap oluşturma (şimdilik önce e-posta + parolayla kayıt, sonra passkey ekleme).
