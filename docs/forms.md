# Herkese açık formlar

İletişim formu, bülten kaydı, geri bildirim gibi oturumsuz yazma noktaları. Ziyaretçi
yayımlanabilir (`pk`) anahtarla gönderir; formları gizli (`sk`) anahtarla yönetirsiniz.
Varsayılan bot koruması hiçbir üçüncü taraf hizmete bağlı değildir.

## Tanım

```sh
curl -X PUT https://api.ornek.com/p/1/v1/forms/iletisim \
  -H "apikey: $QALA_SECRET_KEY" -H 'content-type: application/json' -d '{
    "fields": [
      {"name": "ad", "type": "text", "required": true},
      {"name": "eposta", "type": "email", "required": true},
      {"name": "mesaj", "type": "long", "max": 2000}
    ],
    "honeypot": "website"
  }'
```

Alan tipleri: `text` (tek satır, varsayılan en çok 200), `long` (çok satır, 5000), `email`,
`number`, `bool`. Tanımda olmayan alan gelirse gönderim reddedilir. `pow_max` (varsayılan 50000)
iş ispatı zorluğu, `enabled: false` formu kapatır.

## Sitede

```ts
const qala = createClient({ url, project: 1, key: "pk_..." });
qala.forms.prepare("iletisim");          // sayfa açılınca: görevi al, arka planda çöz
await qala.forms.submit("iletisim", { ad, eposta, mesaj });
```

SDK'sız: `GET /p/{id}/v1/forms/{form}/challenge` → `{token, salt, challenge, maxnumber}`;
`sha256(salt + n) = challenge` olan `n`'yi bulun; `POST /p/{id}/v1/forms/{form}` gövdesi
`{"token", "number": n, "data": {...}}`. Görev ALTCHA biçimindedir.

## Bot koruması

| Katman | Davranış |
|---|---|
| Tek kullanımlık görev | Her gönderim bir görev harcar; görev 2 saat geçerli, ikinci kez kullanılamaz |
| İş ispatı (SHA-256) | Yanlış çözüm reddedilir ve görevi harcar; toplu gönderimi pahalılaştırır |
| Zaman | Görevden 3 saniye önce gelen gönderim spam kutusuna |
| Bal küpü alanı | Görünmez alan doluysa spam kutusuna; alan saklanmaz |
| İçerik | 2'den çok bağlantı, tek kullanımlık e-posta alan adı, son bir günde aynı içerik: spam kutusuna |
| Hız sınırı | IP başına (auth uçlarıyla aynı sınırlayıcı) |
| Veri | Satır sonu içeren tek satırlık alan, kontrol karakteri, geçersiz e-posta: 400 |

Spam belirtisi olan gönderim reddedilmez, `201` alır ve sessizce spam kutusuna yazılır: bot neyin
yakalandığını öğrenmez. Hiçbir şey silinmez; spam kutusunu siz gözden geçirirsiniz.

## Gelen kutusu ve bildirim

- `GET /p/{id}/v1/forms/{form}/submissions?spam=false&limit=50&before=<id>` (sk): yeniden eskiye.
- `PATCH /p/{id}/v1/forms/{form}/submissions/{sid}` `{"spam": false}`: kutular arası taşır.
- `DELETE /p/{id}/v1/forms/{form}/submissions/{sid}`, `DELETE /p/{id}/v1/forms/{form}` (gönderimlerle).
- Spam olmayan her gönderim aynı transaction'da `form.submitted` olayı yazar; web kancası
  (`qala webhooks add ... --events form.submitted`) gönderimi alan değerleriyle birlikte alır.
- Gönderimler 90 gün saklanır.

## Sınırlar

- E-posta bildirimi yok (e-posta gönderimi henüz Qala'da yok); web kancası ile bağlayın.
- Dosya alanı yok.
- Opsiyonel CAPTCHA (Turnstile, hCaptcha) yok.
- JavaScript'siz düz HTML formu doğrudan gönderemez: görev çözümü istemci kodu ister.
