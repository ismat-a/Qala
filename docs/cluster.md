# Çok sunuculu çalışma

Birden çok `qala serve` süreci aynı meta veritabanına bağlanıp bir yük dengeleyicinin arkasında çalışabilir.
Ek bir servis (Redis, Valkey) gerekmez: düğümler birbirini meta veritabanı üzerinden görür.

## Neler paylaşılır

| Konu | Nasıl |
|---|---|
| API anahtarı, imza anahtarı, proje durumu / CORS önbelleği | Meta tetikleyicileri `qala_cluster` kanalına `NOTIFY` atar; her düğüm `LISTEN` eder ve ilgili projenin kayıtlarını önbellekten siler. Anahtar iptali diğer düğümlerde 60 sn'lik TTL'i beklemez. |
| Çıkış, parola değişimi, kullanıcı silme | Kullanıcının `token_version`'ı artınca düğüm `tv` olayı yayımlar; diğer düğümler eski access token'ı hemen reddeder (15 sn'lik TTL yalnızca son çare). |
| Giriş ve ikinci adım deneme sınırı | `rate_counters` (`UNLOGGED`) tablosunda, `(proje, e-posta)` ve `(proje, kullanıcı)` başına; 5 yanlış deneme hangi düğümlere dağılırsa dağılsın 6.'sı `429`. |
| Proje başına saniyede istek sınırı | Süreç içi kova; her düğüm `QALA_PROJECT_RPS`'yi canlı düğüm sayısına böler, toplam yaklaşık sınır kalır (yük eşit dağıtılıyorsa). |
| Arka plan işleri, webhook teslimi, zamanlanmış işler | Zaten `SKIP LOCKED` ve lider kilidi kullanıyordu; değişiklik yok. |
| Realtime | Değişiklik akışı veritabanından okunuyor; her düğüm kendi aboneleri için okur. |

Kanal bağlantısı koparsa düğüm, aradaki olayları kaçırmış olabileceği için önbelleğinin tamamını boşaltır ve
yeniden bağlanır (geri çekilmeyle, en çok 30 sn).

## Düğümler

Her `qala serve` başlarken bir kimlik alır (`HOSTNAME` ya da `qala` adıyla) ve 10 sn'de bir `nodes` tablosuna
kalp atışı yazar; 30 sn sessiz kalan düğüm canlı sayılmaz, bir saat sessiz kalan kayıt silinir. Düzgün
kapanışta (Ctrl-C / SIGINT) kayıt hemen silinir.

```sh
qala nodes
```

## Paylaşılmayanlar

- **IP başına istek sınırı** düğüm başınadır. Saldırgan istekleri düğümlere yayarsa sınır düğüm sayısı kadar
  gevşer; asıl koruma e-posta / kullanıcı başına ortak sayaçtır.
- **Storage (yerel disk):** dosyalar sunucunun diskinde. Çok düğümde depolama dizini paylaşılan bir dosya
  sisteminde (NFS, EFS vb.) olmalı ya da Storage tek düğüme yönlendirilmeli. S3 uyumlu arka uç henüz yok.
- **Eklenti modül önbelleği** düğüm başına; modül değişince özeti değiştiği için eski önbellek kaydı kullanılmaz.

## Kurulum

`qala migrate`'ten sonra `qala_mgmt` olarak:

```sql
GRANT SELECT, INSERT, UPDATE, DELETE ON nodes, rate_counters TO qala_app;
```

`LISTEN` / `NOTIFY` için ek izin gerekmez. PgBouncer kullanılıyorsa `qala serve`'ün meta bağlantısı
`transaction` havuz modunda `LISTEN` tutamaz: `QALA_META_URL` doğrudan Postgres'e ya da `session` modundaki
bir havuza gitmeli.
