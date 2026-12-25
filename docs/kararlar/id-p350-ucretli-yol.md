# ID-P350 notu: ücretli müşteri yolu

Bu not 25 Aralık 2026 Cuma günü yazıldı. Not ücretli müşteri yolunun halkalarını sayar. Not hangi halkanın eksik olduğunu da yazar.

## Yolun halkaları

Müşteri şu sırayla ilerler:

1. Panel aylık teklifi gösterir.
2. Kurum sahibi teklifi onaylar.
3. Panel Stripe ödeme sayfasını açar.
4. Stripe ödeme sonucunu panele bildirir. Bu bildirime webhook denir.
5. Panel faturayı ödendi diye kaydeder.
6. Panel ödenen ek hizmetleri kuruma açar. Örneğin marka ekranı açılır.
7. Kurum sahibi bir ek hizmeti iptal eder. Sonraki fatura o kalemi taşımaz.

## Bu işten önceki durum

| Halka | Durum | Yer |
| --- | --- | --- |
| Teklif | Vardı | `plan.py` ve `/idpass-quote` sayfası |
| Onay | Yarımdı | Onay düğmesi yalnız `/idpass-usage` sayfasında, yalnız aşım varken görünüyordu. |
| Ödeme sayfası | Eksikti | `cloud/checkout.mjs` bir Node kitaplığıydı. Panel bu kitaplığı çağırmıyordu. |
| Webhook | Eksikti | `cloud/payment-hook.mjs` bir kitaplıktı. Panelde bildirim ucu yoktu. |
| Fatura kaydı | Eksikti | Panelde fatura kaydı yoktu. `cloud/invoices.mjs` ayrı bir veritabanına taslak yazıyordu. |
| Ek hizmet hakkı | Eksikti | Ek hizmet kaydını yalnız sistem yöneticisi elle giriyordu. |
| İptal | Bağsızdı | `/idpass-cancel` sayfası vardı. Ödeme ek hizmet kaydı açmadığı için iptal edilecek kayıt yoktu. |

## Karar: halkalar panelin içinde bağlanır

Panel bir Frappe uygulamasıdır ve Python ile çalışır. `cloud/` klasöründeki parçalar Node ile çalışır. Bu parçaları çağırmak için ayrı bir Node servisi gerekirdi. Böyle bir servis bugün yok.

En yalın ve en güvenli yol şudur: Aynı kurallar panelin içinde Python ile uygulanır. Kurallar yeni `control/idpass_cloud/payments.py` dosyasındadır.

- `StripeTestCheckout` sınıfı `cloud/checkout.mjs` içindeki aynı adlı sınıfın kurallarını taşır. Sınıf yalnız `sk_test_` ile başlayan anahtarı kabul eder. Canlı anahtarı reddeder.
- Python sınıfı Stripe'a Node sınıfıyla aynı isteği gönderir. Köprü testi bunu denetler. Test `tests/id-p350-bridge.test.mjs` dosyasındadır.
- Webhook imzasını Stripe'ın yayımladığı yöntem denetler. Yöntem Python'un kendi kitaplığıyla yazıldı. Yeni paket eklenmedi.
- Panel yalnız deneme modundaki bildirimi kabul eder. Canlı bildirim reddedilir. Canlı ödeme ayrı bir onay ister.

## Kurallar

- Ödemeyi yalnız kurum sahibi başlatır. Önce teklifi onaylamış olmalıdır.
- Bir teklif bir fatura açar. İkinci tıklama aynı ödeme sayfasını verir.
- Tekrarlanan bildirim ikinci tahsilat yazmaz. Ek hizmet hakkı da bir kez açılır.
- Kurumun ödenmiş bir ayı sürüyorsa yeni ödeme başlamaz. Bu kural yalnız kullanıcı ücreti olan teklifte de geçerlidir.
- Başka bir teklifin ödeme sayfası açıksa ikinci sayfa açılmaz.
- Ödeme sayfası en geç teklifle birlikte kapanır. Stripe sayfayı en çok 24 saat açık tutar.
- Teklifin kapanmasına 31 dakikadan az kaldıysa ödeme başlamaz. Stripe sayfayı en az 30 dakika açık tutar.
- Kurum sahibi bir ek hizmeti iptal ettiyse o hizmeti taşıyan teklif ödenmez. Fiyat servisi güncel teklifi iptal edilen hizmet olmadan verir.
- Ödeme kaydı ve ek hizmet hakkı aynı işlemde yazılır. Hak yazılamazsa ikisi de geri alınır. Stripe bildirimi yeniden gönderir.
- Hiçbir faturaya uymayan ödeme bildirimi hata kaydına yazılır. Örneğin tutarı tutmayan bildirim böyledir. İade ya da elle eşleştirme bu kayıttan yapılır.
- Aynı ayı ikinci kez ödeyen bildirim yeni hak açmaz. Bu bildirim de hata kaydına yazılır.
- Webhook ucu her adresten dakikada en çok 300 istek kabul eder.
- Stripe'ın otomatik para birimi çevirmesi kapalıdır. Müşteri onaylı fiyatı ABD doları olarak öder. Deneme hesabında bu çevirme açıktı ve sayfa Türk lirası gösterdi.
- Kart bilgisi panele hiç gelmez. Kartı Stripe'ın kendi sayfası alır.
