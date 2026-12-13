# Örnek: kişisel notlar

Tek HTML dosyası; kayıt / giriş ve RLS altında kişisel notlar. Derleme veya paket yok.

```powershell
qala migrate
qala project create notes-demo            # "proje 1 hazır"
qala db push 1 examples/notes/schema.sql
qala keys create 1                        # çıktıyı index.html'deki KEY'e yazın
qala serve
```

`index.html`'i tarayıcıda açın (`python -m http.server` veya doğrudan dosya). İki farklı e-postayla
kayıt olun: her biri yalnızca kendi notlarını görür, ekleyebilir, düzenleyebilir ve silebilir.
Access token 15 dakikada biter; sayfa refresh token ile sessizce yeniler. "Çıkış" refresh token'ları siler.

Not: `schema.sql` UPDATE ve DELETE politikalarını da içerir; önceki sürümü yüklediyseniz tabloyu
yeniden oluşturun veya bu politikaları ayrıca çalıştırın.
