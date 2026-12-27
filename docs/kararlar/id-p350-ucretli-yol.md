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

## Ödeme dökümü, satış belgesi ve iade

Proje sahibi 25 Aralık 2026 Cuma günü üç görevin Stripe deneme modunda denenmesine karar verdi. Görevler IP-U07, IP-U09 ve IP-U12'dir.

### Ödeme dökümü (IP-U07)

- Ödenen fatura Stripe'ın ödeme kimliğini saklar. Kimlik `pi_` ile başlar.
- Sistem yöneticisi `idpass_cloud.payments.reconcile` ucunu çağırır. Uç faturayı Stripe'taki tahsilatla ve bakiye kaydıyla karşılaştırır.
- Tutar, para birimi ya da iade tutmazsa uç farkları listeler.

### Satış belgesi (IP-U09)

- Ödenen her fatura `/idpass-invoice` sayfasında satış belgesi olarak açılır.
- Belge alıcıyı, kalemleri, toplamı ve fiyat sürümünü gösterir. Fiyat sürümü 2026-12'dir.
- Belge "Tutarlara KDV dahil değildir." yazar. Belge e-fatura yerine geçmez. Vergi kararını finans sorumlusu verir.
- Belgeyi yalnız aynı kurumun fatura yetkisi olan üyesi açar. Başka kurumun üyesi aynı reddi alır. Olmayan ya da ödenmemiş belge de aynı reddi alır.

### İade (IP-U12)

- Stripe'ın başarılı iade bildirimi bir iade kaydı açar. Kayıt Stripe'ın iade kimliğiyle adlanır.
- Aynı iadenin ikinci bildirimi yeni kayıt açmaz. Bakiye ikinci kez düşmez.
- İadelerin toplamı ödenen tutarı geçemez. Geçen iade hata kaydına yazılır.
- İade müşterinin satış belgesinde "Hareketler" bölümünde görünür.
- Ürün sahibi 25 Aralık 2026 Cuma günü kuralı verdi. Tam iade ek hizmet hakkını kapatır.
- İadelerin toplamı fatura tutarına ulaşınca iade tam olur.
- Sistem o faturanın açtığı ek hizmetleri iade anında kapatır. Sistem kaydın dönem sonunu iade anına çeker.
- Kısmi iade ek hizmetleri açık bırakır.
- Sistem iptal alanını doldurmaz. İade, kurum sahibinin iptali değildir.
- Aynı iadenin yeni bildirimi açık kalan ek hizmeti de kapatır. Bu kuraldan önce kaydedilen iade de böyle düzelir.
- Kapatma iade kaydıyla aynı işlemde yapılır. Kapatma başarısız olursa iade kaydı da geri alınır. Stripe bildirimi yeniden gönderir.
- Ürün sahibi 26 Aralık 2026 Cumartesi günü ikinci kuralı verdi. Tam iadeden sonra aynı ay yeniden ödeme alınır.
- Tam iade edilen fatura artık o ayı kapsamaz. Kurum sahibi yeni teklifle hemen ödeme yapabilir.
- Kısmi iade edilen fatura ayı kapsamaya devam eder. Bu durumda yeni ödeme dönem bitince başlar.
- Bir teklif tek fatura açar. Bu yüzden iade edilen teklif yeniden ödenmez. Teklif sayfası "Bu teklifin ödemesi iade edildi." yazar. Kurum sahibi güncel teklif ister.
- Yeni ödeme bildirimi gelir. Sistem ek hizmetleri yeni fatura için açar. Yeni dönem ödeme anından bir ay sonra biter.
- Eski bir tam iadenin ek hizmetleri açık kalmış olabilir. Sistem bu hizmetleri yeni ödemeden önce kapatır.
- İade edilen faturanın ödeme bildirimi yeniden gelebilir. Sistem bu bildirimle ek hizmet açmaz.
- Tam iade edilen faturanın satış belgesi ödenen dönemi göstermez.
- Kurum sahibi bir ek hizmeti iadeden önce iptal etmiş olabilir. Bu iptal iadeden sonra da geçerlidir. Bu yüzden yeni teklif o hizmeti içeremez. Bu kural ürün sahibinin kararını bekler.
- Sistem iade toplamını kilitli fatura satırından okur. Böylece aynı anda gelen iki kısmi iade toplamı eksik görmez.
- Stripe bir iadeyi sonradan başarısız sayabilir. Bu durumda ek hizmetler kapalı kalır. Bu kural da ürün sahibinin kararını bekler.
- İade bildirimi ödeme bildiriminden önce gelebilir. Bu durumda iade hata kaydına yazılır ve haklar sonra açılır. Bu sıra da ayrı bir iş olarak çözülmeli.

## Paddle ile ödeme (ID-P356)

Stripe Türkiye'deki şirketlere canlı hesap açmıyor. Bu yüzden 26 Aralık 2026 Cumartesi günü Paddle seçildi. Paddle kayıtlı satıcıdır ve satış vergisini kendisi öder.

- `PaddleTestCheckout` sınıfı `StripeTestCheckout` sınıfıyla aynı arayüzü taşır. Sınıf yalnız Paddle deneme anahtarını kabul eder.
- Sunucu ayarı `idpass_payment_provider` sağlayıcıyı seçer. Değer `stripe` ya da `paddle` olur. Ayar yoksa panel Stripe kullanır.
- Teklif fiyatı vergisiz kalır. Paddle alıcının vergisini fiyatın üstüne ekler.
- Panel Paddle bildirimini `Paddle-Signature` imzasıyla denetler. İmzası tutmayan bildirim reddedilir.
- Aynı ödeme bildirimi ikinci tahsilat yazmaz. Aynı iade bildirimi ikinci iade kaydı açmaz.
- Paddle iadesi onaylanınca kayda geçer. Tam iade ek hizmetleri kapatır. Kısmi iade ek hizmetleri açık bırakır.
- Kart bilgisini Paddle'ın formu alır. Form panelin `/idpass-pay` sayfasında açılır.
- Paddle ödeme sayfasını kendisi kapatmaz. Bu yüzden panel sayfanın süresini kendisi tutar. Süre bitince `/idpass-pay` sayfası açılmaz.
- Süre bittikten sonra alınan ödeme ek hizmet açmaz. Panel bu ödemeyi hata kaydına yazar. Para bu kayda göre iade edilir.
- Paddle'da tekrar anahtarı yoktur. Fatura satırı ve kurum kilidi tek işlem açılmasını sağlar. Kayıt yazılamazsa yeniden denemede ikinci bir işlem açılabilir. Ödenmeyen işlem para almaz. Bu işlemin bildirimi gelirse hata kaydına yazılır.
