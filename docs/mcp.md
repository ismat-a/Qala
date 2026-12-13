# MCP sunucusu

`POST /p/{id}/mcp`: durumsuz Streamable HTTP (MCP 2026-07-28, 2025-11-25, 2025-06-18). Kimlik Data
API ile aynıdır: `apikey` başlığı ve isteğe bağlı `Authorization: Bearer <access token>`. Yetki,
RLS ve hız sınırı da aynıdır. Tarayıcıdan gelen istek (`Origin` başlığı) reddedilir.

## Okuma araçları

| Araç | Ne yapar |
| --- | --- |
| `list_tables` | bu kimliğin görebildiği tablolar, kolonlar, yetkiler |
| `select_rows` | filtreli okuma, en çok 100 satır |

Şema ayrıca `qala://schema/<tablo>` kaynağı olarak okunur.

## Yazma araçları

`insert_rows` (en çok 100 satır), `update_rows`, `delete_rows`. Varsayılan **kapalıdır**:

```sh
qala project mcp-writes <id> on     # kapatmak için: off
```

Kapalıyken araçlar listede görünmez. Açıkken bile:

- Anonim çağıran (yalnızca yayımlanabilir anahtar) yazamaz: oturumlu kullanıcı token'ı ya da
  gizli (`sk`) anahtar gerekir. Kullanıcı yalnızca RLS'in izin verdiği satırları değiştirir.
- Güncelleme ve silme en az bir filtre ister.
- Her yazma iki adımlıdır:
  1. Araç `confirm` olmadan çağrılır. Değişiklik gerçekten denenir (RLS, kısıtlar, tetikleyiciler)
     ama transaction geri alınır. Yanıt: `would_affect`, ilk 20 satır ve `confirm` kimliği.
  2. Kullanıcı satırları görüp onaylarsa, araç **aynı argümanlar** ve `confirm` ile tekrar çağrılır.
     Değişiklik uygulanır ve `qala.mcp_audit`'e (araç, tablo, çağıran, satır sayısı) aynı
     transaction'da yazılır.
- Onay kimliği tek kullanımlıktır, 5 dakika geçerlidir ve araç + argümanlar + çağırana bağlıdır.
  Farklı argümanla ya da başka kimlikle gelirse geçmez ve harcanır; yeni önizleme gerekir.
- Araçlar `destructiveHint: true` ile işaretlidir; MCP istemcileri bu araçları çalıştırmadan önce
  kullanıcıya sorar.

Denetim kaydını gizli anahtarla okuyun: `qala.mcp_audit` (`service` rolüne `SELECT` açık, 1 yıl
saklanır).

### Sınırlar

- Sunucu durumsuz olduğu için MCP **elicitation** (sunucunun istemci üzerinden kullanıcıya doğrudan
  soru sorması) kullanılmaz. Onay adımını kullanıcıya göstermek istemcinin işidir; Qala bunu
  önizleme + tek kullanımlık kimlikle zorunlu kılar ama modelin kullanıcıya sormadan ikinci çağrıyı
  yapmasını teknik olarak engelleyemez. Bu yüzden yazma araçlarını yalnızca güvendiğiniz
  istemcilerde açın ve ajanlara geniş yetkili gizli anahtar yerine kullanıcı token'ı verin.
- Önizleme sırasında `serial` / `identity` sayaçları ilerler (PostgreSQL sayaçları geri alınmaz):
  kimliklerde boşluk oluşabilir.
- Şema değiştiren (DDL) araç yoktur; şema `qala db push` ile değişir.

Yeni sürüme geçince var olan projeler için `qala project upgrade <id>` çalıştırın (tenant 0009).
