# Docker olmadan çalıştırma

Qala tek bir binary'dir; yanında yalnızca bir PostgreSQL (19+) kümesi gerekir. TLS'i binary
yapmaz: HTTPS'i önündeki ters vekil (Caddy / nginx) sonlandırır, Qala yalnızca `127.0.0.1`'i dinler.

## 1. PostgreSQL

Meta veritabanı, yönetim rolü ve HTTP sunucusunun rolü (superuser olarak bir kez):

```sql
CREATE ROLE qala_mgmt LOGIN PASSWORD '...' CREATEROLE CREATEDB BYPASSRLS;
GRANT pg_signal_backend TO qala_mgmt;
CREATE DATABASE qala_meta OWNER qala_mgmt;
-- qala serve bununla çalışır: küme yetkisi yok, meta'da yalnızca gereken tablolar (2. adım)
CREATE ROLE qala_app LOGIN PASSWORD '...';
```

`qala_mgmt` rolleri ve veritabanlarını yönetir; bilgileri yalnızca operatörün kabuğunda durur, servisin
ortamına konmaz. Sızan bir servis ortamı proje verilerine yine ulaştırır (ana anahtar login parolalarını
açar), ama rol / veritabanı oluşturma ve küme yönetimi yetkisi vermez.

Vektör arama (isteğe bağlı) için pgvector paketi kurulur (`apt install postgresql-19-pgvector`); eklenti
superuser ister, proje başına kurulumu [docs/vector.md](vector.md) anlatır.

PostgreSQL portunu internete açmayın; yalnızca Qala'nın makinesinden erişilebilsin.

## 2. Derleme ve kurulum

```powershell
cargo build --release --locked -p qala-cli     # target/release/qala(.exe)
```

Ortam değişkenleri (dosyada tutuluyorsa yalnızca servis hesabı okuyabilsin):

| Değişken | Anlamı |
|---|---|
| `QALA_META_URL` | CLI komutları: `postgres://qala_mgmt:...@localhost:5432/qala_meta`; `qala serve`: aynı adres `qala_app` ile |
| `QALA_ADMIN_URL` | `qala_mgmt`, `.../postgres` veritabanı; yalnızca CLI kullanır, `qala serve` istemez |
| `QALA_MASTER_KEY_FILE` | Ana anahtar dosyası (önerilen): her satır `<sürüm> <32 baytın base64'ü>`, `#` yorum. En yüksek sürüm etkindir; diğerleri rotasyon için yüklü kalır. `qala master-key generate 1 > /etc/qala/master.keys`, sonra `chmod 600`. **Kaybı, proje sırlarının kaybıdır**: yedekleyin |
| `QALA_MASTER_KEY` | Dosya yerine tek anahtar: 32 baytın base64'ü (`openssl rand -base64 32`); sürümü `QALA_MASTER_KEY_ID` (varsayılan 1). `QALA_MASTER_KEY_FILE` ile birlikte verilemez |
| `QALA_ENV` | `production`: `QALA_CORS_ORIGINS` yoksa veya ağ üzerindeki `QALA_META_URL` / `QALA_ADMIN_URL` `sslmode=verify-full` değilse sunucu başlamaz (loopback ve Unix soketi muaf) |
| `QALA_CORS_ORIGINS` | `https://uygulamam.com,https://www.uygulamam.com` (virgülle; yol, `*` ve sondaki `/` yok) |
| `QALA_PROJECT_RPS` | Data API'de proje başına saniyede istek, süreç başına (varsayılan 200, patlama payı iki katı; `0`: sınır yok). Aşan istek `429` + `Retry-After` alır |
| `QALA_STORAGE_DIR` | Storage dosyalarının dizini (`<dizin>/<proje>/<nesne id>`). Verilmezse Storage uçları kapalı (`404`). Tek düğüm içindir: birden çok kopya aynı dizini (paylaşılan disk) görmeli. Yedeğe veritabanıyla birlikte alınmalı |
| `QALA_PUBLIC_URL` | Sunucunun dışarıdan görünen kökü (`https://api.ornek.com`, yol yok). OAuth dönüş adresi bundan kurulur; verilmezse OAuth uçları kapalı (`404`). Ayrıntı: [oauth.md](oauth.md) |
| `QALA_WEBHOOK_ALLOW_PRIVATE` | `1`: webhook'lar http'ye ve yerel / özel ağ adreslerine de gider. **Yalnızca geliştirme**: prodüksiyonda (`QALA_ENV=production`) sunucu başlamaz. Webhook işçisi her `qala serve` sürecinde çalışır; giden https trafiğine izin verilmeli |
| `QALA_STORAGE_MAX_BYTES` | Tek dosyanın üst sınırı (varsayılan 50 MiB); bucket'ın `max_bytes`'ı daha küçükse o geçerli. İstek zaman aşımı 30 sn olduğu için büyük dosyalar yavaş bağlantıda kesilebilir |
| `QALA_CLAMAV` | `host:port`: yüklemeler ClamAV (`clamd`) ile taranır; zararlı `422`, tarayıcıya ulaşılamazsa `503` ([scan.md](scan.md)). `QALA_CLAMAV_TIMEOUT_SECS` varsayılan 30 |
| `QALA_SCAN` | `eicar`: yalnızca test dizesini tanıyan yerel tarayıcı (geliştirme); üretimde reddedilir |

```powershell
qala doctor                        # ortam, bağlantı ve rol yetkilerini denetler; eksikse ne yapılacağını yazar
qala migrate                       # sonra aşağıdaki grant'ler
qala project create uygulamam      # "proje 1 hazır"
qala db push 1 schema.sql
qala keys create 1                 # qala_pk_v1_1_... → istemciye
qala keys create 1 --secret --expires-days 90   # qala_sk_v1_1_... → yalnızca kendi sunucunuza (RLS'yi atlar)
qala keys revoke qala_pk_v1_1_...  # sızan anahtarı kapatır (en geç 60 sn); anahtar elde yoksa --id
qala secrets scan .                # dağıtımdan önce: dosyalarda sk anahtarı var mı
qala usage 1 --days 7              # günlük rest / auth / 429 sayıları (UTC)
qala project upgrade 1          # sonraki sürümlerde, mevcut projeler için
qala project cors 1 https://uygulamam.com   # yalnızca bu projeye; --clear ile QALA_CORS_ORIGINS'e döner
qala serve --listen 127.0.0.1:8080   # QALA_META_URL qala_app ile, QALA_ADMIN_URL yok
```

`qala migrate`'ten sonra, `qala_meta`'da `qala_mgmt` olarak (yeni sürüm meta'ya tablo eklerse sürüm
notu ek grant'i yazar):

```sql
GRANT CONNECT ON DATABASE qala_meta TO qala_app;
GRANT SELECT ON projects, project_secrets, api_keys, signing_keys, refresh_tokens TO qala_app;
GRANT INSERT ON signing_keys TO qala_app;
GRANT INSERT, UPDATE, DELETE ON refresh_tokens TO qala_app;
GRANT UPDATE (last_used_at) ON api_keys TO qala_app;
GRANT SELECT, INSERT, UPDATE ON usage_daily TO qala_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON idempotency_keys TO qala_app;
GRANT SELECT, UPDATE ON webhooks TO qala_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON webhook_deliveries TO qala_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON mfa_totp, mfa_recovery_codes, mfa_challenges TO qala_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON privacy_requests TO qala_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON passkeys, webauthn_challenges TO qala_app;
GRANT SELECT ON plugins TO qala_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON nodes, rate_counters TO qala_app;
GRANT SELECT ON oauth_providers TO qala_app;
GRANT SELECT, INSERT, DELETE ON oauth_states, oauth_codes TO qala_app;
```

`sk` anahtarı sızarsa: `qala keys rotate <anahtar> --overlap-hours 0` (veya `revoke`), sonra yeni anahtarı sunucuya
yerleştirin. Planlı değişimde örtüşme (en çok 24 saat) eski ve yeni anahtarın birlikte çalışmasını sağlar.

## 3. HTTPS: Caddy (sertifika otomatik)

```
api.uygulamam.com {
    reverse_proxy 127.0.0.1:8080
}
```

## 4. Servis olarak çalıştırma

**Linux (systemd)**, `/etc/systemd/system/qala.service`:

```ini
[Service]
ExecStart=/usr/local/bin/qala serve --listen 127.0.0.1:8080
# yalnızca QALA_META_URL (qala_app), QALA_MASTER_KEY_FILE, QALA_ENV, QALA_CORS_ORIGINS
EnvironmentFile=/etc/qala/env
User=qala
Restart=on-failure
```

**Windows:** [NSSM](https://nssm.cc) ile (`nssm install qala C:\qala\qala.exe serve --listen 127.0.0.1:8080`,
ortam değişkenlerini `nssm set qala AppEnvironmentExtra ...` ile verin) ya da Görev Zamanlayıcı'da
"başlangıçta çalıştır" görevi.

## 5. Ana anahtar rotasyonu

Ana anahtar yalnızca proje veri anahtarlarını (DEK) sarar. Rotasyon her DEK'i yeni anahtarla yeniden
sarar; proje sırları (login şifreleri, JWT imza anahtarları) yeniden şifrelenmez, kesinti olmaz.

```sh
qala master-key generate 2 >> /etc/qala/master.keys   # dosyada artık 1 ve 2 var; 2 etkin
# 1) Tüm qala serve kopyalarını yeniden başlatın: yeni sırlar 2 ile sarılır, eskiler 1 ile çözülür.
qala master-key rotate                                 # QALA_META_URL qala_mgmt ile; tekrar çalıştırılabilir
qala master-key status                                 # "sürüm 1: 0 sır (yüklü, kullanılmıyor)"
# 2) Sürüm 1'in satırını dosyadan silin (yedeğini ayrı saklayın), sunucuları yeniden başlatın.
```

- Sıra önemli: sunucular yeni halkayla başlamadan `rotate` çalıştırılırsa, eski halkalı sunucu yeniden
  sarılmış satırları çözemez (`ana anahtar sürümü 2 yüklü değil`).
- `rotate` her partiyi (varsayılan 500 satır, `--batch`) ayrı transaction'da yazar. Eski anahtar yanlış
  yüklenmişse ilk çözülemeyen satırda durur; o parti geri alınır, önceki partiler kalır.
- `qala doctor`, halkada olmayan bir sürümle sarılı sır varsa hata, eski sürümde sır kalmışsa uyarı verir.

## Bilinen sınırlar

- Giriş sınırı süreç içidir: tek kopya çalıştırın.
- IP sınırı (parola / token uçları, proje ve IP başına dakikada 30) süreç içidir. İstemci IP'si
  `X-Forwarded-For`'dan yalnızca aynı makinedeki (loopback) vekilden okunur. Caddy bunu kendisi ekler;
  nginx'te `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;` gerekir, yoksa herkes tek IP sayılır.
- Yedekleme: proje başına `qala backup create` (bkz. [backup.md](backup.md)); meta veritabanı için `pg_dump` (sürümü sunucuyla aynı olmalı) ve ana anahtar dosyası (rotasyonda eski sürümler dahil, yedek ondan eskiyse). Storage dosyalarının da yedeğe girmesi için CLI'ya sunucuyla aynı `QALA_STORAGE_DIR` verin.
- Çıkışta access token'ı kapatan `tv` önbelleği süreç içidir ve 15 sn'de tazelenir: birden çok kopyada bir kopyadaki çıkış diğerlerinde en geç 15 sn sonra etkili olur.
- Yeni binary kurulunca önce `qala migrate` (yeni meta kolonları olmadan tarayıcı çağrıları reddedilir).
- Qala yeni sürümde tenant nesneleri (ör. `auth.*` fonksiyonları) ekleyebilir. Yeni binary'yi kurduktan sonra her etkin proje için
  bir kez `qala project upgrade <id>` çalıştırın (tekrar çalıştırılabilir, kullanıcı tablolarına dokunmaz); yapılmazsa
  ilgili özellik (ör. çıkış, parola değiştirme) eski projelerde hata verir.
