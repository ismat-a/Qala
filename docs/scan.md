# Yüklemede virüs taraması

Storage'a yüklenen her dosya, kayıt eklenmeden önce taranabilir. Tarayıcı takılabilir bir arayüzdür
(`qala_server::scan::VirusScanner`); Qala iki uygulamayla gelir.

| Ayar | Tarayıcı | Ne zaman |
|---|---|---|
| `QALA_CLAMAV=host:port` | ClamAV (`clamd`, `INSTREAM` protokolü, TCP) | Üretim |
| `QALA_SCAN=eicar` | Yalnızca EICAR test dizesini tanır | Geliştirme ve testler; `QALA_ENV=production`'da sunucu başlamaz |

İkisi de yoksa tarama yapılmaz. `QALA_CLAMAV_TIMEOUT_SECS` (varsayılan 30) taramanın üst süresidir.

## Davranış

- Dosya önce geçici yere yazılır (boyut sınırı ve özet burada), sonra taranır.
- **Zararlı:** `422 unprocessable` ("dosya zararlı içerik taşıyor"); geçici dosya silinir, kayıt eklenmez.
  `qala::audit` hedefiyle bir uyarı günlüğe düşer: proje, bucket, tarayıcı ve imza adı (nesne adı istemciden
  geldiği için yazılmaz).
- **Tarayıcıya ulaşılamadı / zaman aşımı / tarayıcı hatası:** `503` (`Retry-After: 30`). Kapalı başarısızlık:
  taranmamış dosya kabul edilmez.
- Var olan dosyalar yeniden taranmaz; imza veritabanı güncellendiğinde eski yüklemeler için ayrı tarama
  yapılmalı (henüz yok).

## ClamAV kurulumu

ClamAV anahtar ya da hesap gerektirmez. Örnek (Debian / Ubuntu):

```sh
apt install clamav-daemon clamav-freshclam
# /etc/clamav/clamd.conf:
#   TCPSocket 3310
#   TCPAddr 127.0.0.1
#   StreamMaxLength 50M        # QALA_STORAGE_MAX_BYTES'tan küçük olmamalı
systemctl enable --now clamav-freshclam clamav-daemon
QALA_CLAMAV=127.0.0.1:3310 qala serve
```

`StreamMaxLength` yüklemeden küçükse `clamd` hata döner ve yükleme `503` alır. `clamd`'i yalnızca yerel ağda
dinletin; protokolde kimlik doğrulama yoktur.

Docker ile: `docker run -d -p 127.0.0.1:3310:3310 clamav/clamav`.

## Başka bir tarayıcı

Ticari bir tarama API'si (anahtar gerektiren) eklemek için `VirusScanner`'ı uygulayıp
`Storage::with_scanner` ile takın. `scan` dosya yolunu alır ve `Verdict::Clean` / `Verdict::Infected(imza)`
ya da hata döner; hata yüklemeyi `503` ile reddeder.
