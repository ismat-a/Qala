# Proje kopyası ve anonimleştirme

`qala project branch <kaynak> <yeni-slug> [--anonymize] [--seed S]` kaynak projenin bir kopyasını yeni
bir projede açar. Geliştirme, hata ayıklama ve test için gerçek veriye benzeyen ama kişisel veri içermeyen
bir ortam kurmanın yolu budur.

## Ne kopyalanır

1. **Şema:** kaynakta `qala db push` ile çalışmış her SQL dosyası (tenant 0007 `qala.user_sql_log`) aynı
   sırayla yeni projede yeniden çalıştırılır. Tablolar, RLS politikaları, fonksiyonlar, yorumlar aynen kurulur.
   Geçmiş, tenant 0007'den sonra çalışan `db push`'lardan başlar; daha önce kurulmuş bir projede önce şemayı
   bir kez daha `db push` ile uygulayın (ya da `CREATE ... IF NOT EXISTS` ile yazılmış dosyaları).
   Dosyalarda kaynağın rol adları (`p_<kaynak>_anon`, `_user`, `_service` …) tam tanımlayıcı olarak geçiyorsa
   kopyanın rolleriyle değiştirilir; böylece `GRANT`'lar kopyada doğru rollere gider. Kaynakta kurulu eklentiler
   (ör. pgvector) önce hedefe kurulur.
2. **Veri:** kaynaktan tek bir anlık görüntü (`REPEATABLE READ READ ONLY`) alınır ve hedefe tek transaction'da
   yazılır; arada hata olursa hedefte hiç satır kalmaz.
   - `auth.users` (id, e-posta, parola özeti, token sürümü)
   - `storage.buckets`
   - `public` şemasındaki bütün tablolar, yabancı anahtar sırasıyla; üretilen (`GENERATED`) kolonlar atlanır,
     sayaçlar (`serial`, `identity`) kaldığı yerden devam eder.
3. **Kopyalanmayanlar:** Storage dosyaları ve `storage.objects`, oturumlar, TOTP, API anahtarları,
   web kancaları, realtime ve olay günlükleri. Kopyalama sırasında tetikleyicilerin yazdığı olaylar silinir.
   Kendi tetikleyicileriniz (örneğin bir denetim tablosuna yazan) kopyalama sırasında da çalışır.

Veri `COPY ... (FORMAT binary)` ile akar; tablo belleğe alınmaz.

## Anonimleştirme

`--anonymize` ile kişisel veri kolonları aktarılırken maskelenir; gerçek değer hedefe hiç yazılmaz.

| Maske | Sonuç |
|---|---|
| `email` | `u<12 hane>@example.invalid` |
| `name` | `Kişi <6 hane>` |
| `phone` | `+90` + 10 hane |
| `text` | 16 hanelik özet |
| `null` | `NULL` (kolon NOT NULL ise özet) |
| `keep` | olduğu gibi |

Hangi kolonun maskeleneceği:

- Kolon yorumu `qala:mask=<maske>` ise o maske. `qala:mask=keep` ad tahminini kapatır.
- Yorum yoksa ad: `email`, `*_email`, `eposta` → email; `phone`, `telefon`, `gsm`, `*_phone` → phone;
  `name`, `first_name`, `last_name`, `full_name`, `ad`, `soyad`, `ad_soyad`, `isim`, `username` → name;
  `address`, `adres`, `tckn`, `national_id`, `ssn`, `iban`, `birth_date`, `dogum_tarihi` → text;
  `ip`, `ip_address` → null.
- Maske yalnızca metin tiplerine uygulanır; metin olmayan bir kolon maskelenecekse boş kolon `NULL` olur,
  NOT NULL kolon olduğu gibi kalır (yorumla `keep` ya da tipi değiştirmek dışında seçenek yok).
- `auth.users`: e-posta kullanıcı kimliğinden türetilir (benzersizlik korunur), parola özeti geçersiz yapılır;
  kopyada kimse parolayla giremez. Kullanıcı kimlikleri korunur, yani tablolar arası ilişkiler bozulmaz.

Maske `md5(tohum || ':' || değer)`'den türer: aynı tohum ve aynı değer her yerde aynı sonucu verir
(iki tabloda aynı e-posta aynı sahte e-postaya dönüşür). Tohum verilmezse rastgele seçilir ve hiçbir yerde
saklanmaz; `--seed` ile aynı kopya tekrar üretilebilir. Tohumu bilen biri tahmin edilebilir değerleri
(örneğin telefon numaraları) deneyerek geri çevirebilir; tohumu gizli tutun.

## Sınırlar

- Kopya süresizdir; iş bitince `qala project delete <id> --now` ile silin (otomatik süre sonu yok).
- Kopyalama sırasında kaynak okunabilir ve yazılabilir kalır; kopya başladığı anın görüntüsüdür.
- Kopya yarıda kalırsa yeni proje şemalı ama boş kalır; silip tekrar deneyin.
