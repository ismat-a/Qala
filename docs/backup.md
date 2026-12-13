# Proje yedeği (Yedekleme v2)

`qala backup` bir projeyi tek bir tutarlı anlık görüntüden dizine yazar ve yeni bir projeye geri
yükler. `pg_dump` gerekmez: PostgreSQL 16 istemcisi PostgreSQL 19 sunucusunu dökemediği için Qala
kendi mantıksal yedeğini alır (ikili `COPY`).

```sh
qala backup create 42 --out /var/backups/qala/42-$(date +%F) --verify
qala backup restore /var/backups/qala/42-2026-12-13 --as-project dukkan-geri
qala backup drill 42          # yedek + geçici projeye geri yükleme + süreler, sonra silinir
```

Storage dosyaları için `QALA_STORAGE_DIR` ortam değişkenini sunucunun Storage diziniyle aynı
verin. Verilmezse yalnızca nesne kayıtları yedeklenir.

## Neler alınır

| Kapsam | İçerik |
| --- | --- |
| Şema | `qala db push` geçmişi (tenant 0007'den beri kayıtlı); geri yüklemede sırayla yeniden oynatılır |
| `auth.users` | kimlik, e-posta, parola özeti; kullanıcılar aynı parolayla girer |
| Storage | `storage.buckets`, `storage.objects` ve `files/` altındaki dosyalar |
| Formlar | `qala.forms`, `qala.form_submissions` |
| `public` | tüm tablolar, yabancı anahtar sırasıyla |

Hepsi tek bir `REPEATABLE READ READ ONLY` işlemde okunur; yedek bir ana karşılık gelir
(`manifest.json` içinde `snapshot_at`). Yazma trafiği durdurulmaz.

Dizin yapısı:

```
manifest.json     biçim, sürüm, proje, anlık görüntü zamanı, şema, tablo listesi (satır sayısı, --verify ile özet)
data/0001.bin     tablo başına ikili COPY
files/<uuid>      Storage dosyaları
```

`manifest.json` en son ve atomik yazılır: manifest'i olmayan dizin yarım yedektir.

## Neler alınmaz

Anahtarlar (pk/sk), JWT imza anahtarları, oturumlar ve yenileme jetonları, webhook'lar, CORS
ayarları, MFA kayıtları, gizlilik talepleri ve olay kuyruğu yeni projede yoktur. Bunlar meta
veritabanında ya da ana anahtarla şifreli tutulur; başka bir projeye taşınmaları güvenlik açığı
olur. Geri yüklemeden sonra `qala keys create <yeni-id>` ile anahtar açın, webhook'ları yeniden tanımlayın.

## Geri yükleme

Geri yükleme her zaman **boş, yeni** bir projeye yapılır (`--as-project <slug>` projeyi açar ve
kurar). Var olan projenin üzerine yazmak yoktur: eski hâline dönmek için yeni projeye yükleyip
uygulamayı ona çevirin.

Tüm veri tek işlemde yüklenir. Satır sayısı ya da (`--verify` ile alınmışsa) tablo özeti tutmazsa
işlem geri alınır, proje boş kalır; `qala project delete <id> --now` ile silip tekrar deneyin.
Manifest'teki tablo ve kolon adları hedefte gerçekten var olmalı, dosya adları yalnızca
`data/NNNN.bin` olabilir; elle değiştirilmiş yedek reddedilir. Kimlik sayaçları en büyük değerden
devam eder.

## Tatbikat (RPO / RTO)

`qala backup drill <id>` doğrulamalı yedek alır, `drill-<id>-<zaman>` projesine yükler ve JSON
rapor basar: tablo ve satır sayısı, bayt, dosya, `backup_secs`, `restore_secs` (RTO'nun veri
kısmı). RPO yedek aralığınızdır. `--keep` geçici projeyi incelemek için bırakır.

## Zamanlama

Qala yedekleri kendisi zamanlamaz. systemd örneği:

```ini
# /etc/systemd/system/qala-backup@.service
[Service]
Type=oneshot
EnvironmentFile=/etc/qala/env
ExecStart=/bin/sh -c 'qala backup create %i --out /var/backups/qala/%i-$(date +%%F-%%H%%M) --verify'

# /etc/systemd/system/qala-backup@.timer
[Timer]
OnCalendar=*-*-* 03:00
Persistent=true
[Install]
WantedBy=timers.target
```

`systemctl enable --now qala-backup@42.timer`. Eski yedekleri silmek için
`find /var/backups/qala -maxdepth 1 -mtime +14 -exec rm -r {} +`. Tatbikatı ayda bir çalıştırın ve
raporu saklayın.

Yedek dizini şifrelenmez: diskte şifreli bir birimde tutun ya da makineden çıkarmadan önce
şifreleyin (ör. `tar c DIR | age -r <alıcı> > yedek.tar.age`). Ana anahtar dosyası bu yedekte
yoktur ve ayrıca yedeklenmelidir (bkz. [deploy.md](deploy.md)).

## Henüz yok

- Yerleşik şifreleme ve sıkıştırma, S3 gibi uzak hedefe yükleme
- Zamanlayıcı ve saklama politikası (yukarıdaki systemd / cron kullanımı)
- Artımlı yedek ve zamana göre geri dönüş (PITR): bunlar küme düzeyindedir
  (`pg_basebackup --incremental`, WAL arşivi) ve tek proje yedeğinin yerini değil, yanını tutar
- 0007'den önce kurulmuş projelerin şeması geçmişte yoktur; bu projelerde önce şemayı bir kez
  `qala db push` ile kaydedin
