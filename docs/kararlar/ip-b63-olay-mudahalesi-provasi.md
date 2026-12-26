# IP-B63 kararı: olay müdahalesi provası

Bu belge IP-B63 görevinin prova senaryosudur. Belgeyi bir ajan hazırladı.

Ürün sahibi senaryoyu 25 Aralık 2026 Cuma günü onayladı. Prova aynı gün deneme ortamında yapıldı. Sonuçlar "Olay kaydı" bölümündedir.

## Bu prova neyi dener?

Bir olay olunca üç kişi birbirine haber verir:

- Destek sorumlusu müşterinin bildirimini alır.
- Teknik sorumlu arızayı inceler ve giderir. Bu rolü DevOps sorumlusu üstlenir.
- Veri sorumlusu kişisel verinin etkilenip etkilenmediğine karar verir.

Prova bu haber yolunu baştan sona dener. Sonunda bir olay kaydı çıkar.

## Kurallar

- Prova canlı sunucuda yapılmaz. Prova yalıtılmış deneme ortamında yapılır. Bu ortamı IP-B58 görevi kurar.
- Provada gerçek kişi verisi kullanılmaz. Yalnız uydurma deneme hesabı kullanılır.
- İletilerde parola, anahtar, belirteç ve oturum bilgisi bulunmaz.
- İletilerde başka müşterinin verisi bulunmaz.
- Hata kaydı yalnız hata kodunu ve işlem kimliğini taşır. Bu kural `tests/id-118.test.mjs` testindedir.

## Senaryo A: doğrulama e-postaları gitmiyor

Giriş sunucusu e-postayı Resend ile gönderir. Ücretsiz plan günde 100 e-posta gönderir. Kota biterse kayıt ve parola sıfırlama e-postaları gitmez.

Teknik sorumlu deneme ortamında arızayı şöyle canlandırır. E-posta sunucusunun adresini var olmayan bir adla değiştirir. Deneme ortamı Resend yerine Mailpit kullanır. Bu yüzden anahtar yerine adres bozulur. Sonuç aynıdır: e-posta gitmez.

Adımlar şunlardır:

1. Destek sorumlusu deneme müşterisinden bildirim alır. Bildirim "Doğrulama e-postası gelmedi" der.
2. Destek sorumlusu olay kaydını açar. Kayda saati ve bildirimin özetini yazar.
3. Destek sorumlusu teknik sorumluya haber verir.
4. Teknik sorumlu Keycloak günlüğünde e-posta hatasını bulur.
5. Teknik sorumlu doğru anahtarı geri koyar. Bir deneme e-postası gönderir.
6. Teknik sorumlu iyileşme saatini kayda yazar.
7. Destek sorumlusu müşteriye düzeltme iletisini gönderir.

Bu senaryoda kişisel veri sızmaz. Veri sorumlusu yalnız bilgi alır.

## Senaryo B: kişisel veri sızıntısı şüphesi

Teknik sorumlu günlükte beklenmeyen bir dışa aktarım görür. Dışa aktarım deneme hesaplarının verisini içerir. Provada şüpheli bir yönetici hesabı kullanıcı listesini okur.

Adımlar şunlardır:

1. Teknik sorumlu olay kaydını açar. Kayda saati ve gördüğünü yazar.
2. Teknik sorumlu veri sorumlusuna hemen haber verir.
3. Teknik sorumlu ilgili hesabın erişimini kapatır.
4. Veri sorumlusu etkilenen veriyi ve kişi sayısını kayda yazar.
5. Veri sorumlusu bildirim kararını verir. Karar resmî makama ve kişilere bildirim yapılıp yapılmayacağını söyler.
6. Destek sorumlusu müşteri iletisini veri sorumlusunun onayıyla gönderir.

GDPR'ın 33. maddesi resmî makama bildirim için 72 saat süre koyar. Hukuki değerlendirme veri sorumlusundadır. Bu belge hukuki görüş vermez.

## İleti örnekleri

İleti örnekleri gizli bilgi taşımaz. Örnekler yalnız şunları söyler: ne oldu, ne zaman oldu, ne yapıldı ve sonra ne olacak.

Senaryo A için müşteri iletisi:

> Doğrulama e-postaları saat 10.00 ile 10.40 arasında gönderilemedi. Sorunu giderdik. Yeni bir doğrulama e-postası isteyebilirsiniz.

Senaryo B için ilk iç ileti:

> Saat 14.05'te beklenmeyen bir dışa aktarım gördük. İlgili istemcinin erişimini kapattık. Veri sorumlusunun kararını bekliyoruz.

## Olay kaydı

Prova 25 Aralık 2026 Cuma günü b3d'deki deneme ortamında yapıldı. Saatler UTC'dir. Prova betiği metaops deposunda `sunucu/idpass-deneme/olay-provasi.sh` dosyasıdır. Üç rolü bu provada ajan canlandırdı. Roller arasındaki iletiler Mailpit deneme posta kutusuna gerçekten gönderildi. Gerçek kişi verisi kullanılmadı.

| Alan | Senaryo A | Senaryo B |
| --- | --- | --- |
| Olayın fark edildiği saat | 11:51:19, müşteri bildirimi | 11:55:27, dışa aktarım günlükte görüldü |
| Olay kaydını açan rol | Destek sorumlusu, 11:51:19 | Teknik sorumlu, 11:55:27 |
| Haber verilen roller ve saatleri | Teknik sorumlu 11:51:19, veri sorumlusu 11:51:20 | Veri sorumlusu 11:55:27, destek sorumlusu 11:55:34 |
| Müdahale | Teknik sorumlu günlükte `UnknownHostException: posta-yok` hatasını buldu. E-posta sunucusunun adresini düzeltti. | Teknik sorumlu şüpheli yönetici hesabını 11:55:33'te kapattı. Hesap yeniden giremedi. |
| İyileşme saati | 11:51:26, deneme e-postası gitti | 11:55:34, erişim kapalı doğrulandı |
| İletişim kararı | Müşteriye düzeltme iletisi gönderildi. | Veri sorumlusu karar verdi: etkilenen veri 51 uydurma deneme hesabının kullanıcı adıdır. Resmî makama bildirim gerekmez. Gerçek olayda 72 saatlik süre işler. Müşteriye bilgi iletisi gönderildi. |
| İletiyi onaylayan rol | Destek sorumlusu | Veri sorumlusu, 11:55:34 |
| İletide gizli bilgi var mı? | Yok. İletide parola, anahtar ve belirteç yok. | Yok. İletide parola, anahtar ve başka müşterinin verisi yok. |
| Prova sonrası düzeltilecekler | Gerçek nöbetçi kanalı seçilmeli. Deneme ortamında iletiler Mailpit'e gider. | Yönetim olaylarının kaydı canlıda açık olmalı. Böylece dışa aktarım günlükte görünür. Provada bir istemcinin yönetim isteği 401 hatası verdi. Bu yüzden prova yönetici hesabıyla yapıldı. Nedeni ayrıca incelenmeli. |

Provada bir hata da yakalandı. Betiğin ilk sürümü 401 yanıtını bir kayıt diye saydı. Kayıt yanlış olarak "1 kullanıcı okundu" diyordu. Betik yanıt kodunu denetleyecek biçimde düzeltildi. Prova yeniden yapıldı. Tablodaki değerler düzeltilmiş provadır.

## Onay kaydı

| Karar | Onaylayan rol | Tarih |
| --- | --- | --- |
| Senaryo onaylandı | Ürün sahibi | 25 Aralık 2026 Cuma |
| Prova yapıldı | Ajan, ürün sahibinin isteğiyle (D-10) | 25 Aralık 2026 Cuma |
