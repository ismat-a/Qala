# Vektör arama (pgvector)

Qala, [pgvector](https://github.com/pgvector/pgvector) eklentisiyle `vector` kolonlarında benzerlik araması yapar.
Eklenti proje başına açılır; Data API'nin RLS kuralları aramada da geçerlidir.

## Açma

pgvector, PostgreSQL'in güvenilir (trusted) eklentilerinden değildir; kurmak için superuser gerekir.

1. Sunucuya paketi kurun (Debian / Ubuntu, PGDG deposu): `apt install postgresql-19-pgvector`.
   Docker'da `pgvector/pgvector:pg19` imajı eklentiyle gelir.
2. `qala project vector <id>` projeye eklentiyi kurar. Yönetim rolü (`qala_mgmt`) superuser değilse komut
   durur ve superuser olarak çalıştırılacak satırı yazar:

   ```sh
   psql -d p_<id> -c 'CREATE EXTENSION IF NOT EXISTS vector WITH SCHEMA public'
   ```

   Ardından `qala project vector <id>` tekrar çalıştırılabilir (bir şey yapmaz).

Eklenti `public` şemasına kurulur; tür `public.vector` olarak da yazılabilir.

## Tablo

```sql
CREATE TABLE public.documents (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  owner uuid NOT NULL DEFAULT auth.uid(),
  category text,
  body text,
  embedding vector(1536) NOT NULL
);
ALTER TABLE public.documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.documents FORCE ROW LEVEL SECURITY;
CREATE POLICY own ON public.documents FOR ALL TO authenticated
  USING (owner = auth.uid()) WITH CHECK (owner = auth.uid());
-- Büyük tablolarda yaklaşık arama indeksi:
CREATE INDEX ON public.documents USING hnsw (embedding vector_cosine_ops);
```

Satır eklemek için Data API yeterlidir: vektör JSON dizisi ya da `"[0.1,0.2,...]"` metni olarak gönderilir.
Gömme (embedding) üretimi Qala'nın işi değildir; istemci ya da bir arka uç işi kendi modeliyle üretir.

## Arama

```http
POST /p/{id}/v1/rest/documents/search
apikey: <pk>
Authorization: Bearer <access token>

{"column": "embedding", "vector": [0.01, ...], "k": 5, "metric": "cosine",
 "filter": {"category": "eq.notlar"}, "max_distance": 0.4}
```

| Alan | Anlamı |
| --- | --- |
| `column` | `vector(n)` türünde kolon. Başka türde ya da boyutu tutmayan vektörde `400` |
| `vector` | Sorgu vektörü (en çok 16 000 boyut) |
| `k` | Kaç satır (1–100, varsayılan 10) |
| `metric` | `cosine` (`<=>`, varsayılan), `l2` (`<->`), `inner_product` (`<#>`, negatif iç çarpım) |
| `filter` | Data API filtreleri (`eq.`, `gt.`, `is.null` …), aynı sözdizimiyle. `order` / `limit` / `offset` yok |
| `max_distance` | Bu uzaklıktan uzak satırlar dönmez |

Yanıt en yakından başlayarak satırların JSON dizisidir; aranan vektör kolonu yanıtta yoktur (büyük), yerine
`_distance` vardır. Rol, `GET /rest` ile aynıdır: Bearer varsa `user`, yoksa anahtara göre `anon` ya da `service`.
Yalnızca Data API'ye açık tablolar (RLS + FORCE RLS) aranabilir.

JS SDK: `client.from("documents").eq("category", "notlar").search("embedding", v, { k: 5 })`.

İndeksin hangi metrik için kurulduğu önemlidir: `vector_cosine_ops` yalnızca `cosine` aramasını hızlandırır.

## Kopya ve yedek

Proje kopyası (`qala project branch`) ve yedekten geri yükleme, kaynakta kurulu eklentileri hedefte de kurar
(yedeğin `manifest.json`'unda `extensions`). Yönetim rolü superuser değilse işlem şemayı yeniden oynatmadan
önce durur ve yukarıdaki psql satırını verir; hedef projeye eklentiyi kurup komutu tekrar çalıştırın.
