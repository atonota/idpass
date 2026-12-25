# IP-B63 karar taslağı: olay müdahalesi provası

Bu belge IP-B63 görevinin prova senaryosudur. Belgeyi bir ajan hazırladı.

Bu belge bir taslaktır. Ürün sahibi senaryoyu onaylar. Prova onaydan sonra yapılır.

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

Teknik sorumlu deneme ortamında kotayı şöyle canlandırır. E-posta anahtarını geçersiz bir değerle değiştirir.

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

Teknik sorumlu günlükte beklenmeyen bir dışa aktarım görür. Dışa aktarım bir deneme hesabının verisini içerir.

Adımlar şunlardır:

1. Teknik sorumlu olay kaydını açar. Kayda saati ve gördüğünü yazar.
2. Teknik sorumlu veri sorumlusuna hemen haber verir.
3. Teknik sorumlu ilgili istemcinin erişimini kapatır.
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

Prova sonunda bu tablo doldurulur.

| Alan | Senaryo A | Senaryo B |
| --- | --- | --- |
| Olayın fark edildiği saat | | |
| Olay kaydını açan rol | | |
| Haber verilen roller ve saatleri | | |
| Müdahale | | |
| İyileşme saati | | |
| İletişim kararı | | |
| İletiyi onaylayan rol | | |
| İletide gizli bilgi var mı? | | |
| Prova sonrası düzeltilecekler | | |

## Onay kaydı

| Karar | Onaylayan rol | Tarih |
| --- | --- | --- |
| Senaryo onaylandı | Ürün sahibi | |
| Prova yapıldı | Ürün sahibi | |
