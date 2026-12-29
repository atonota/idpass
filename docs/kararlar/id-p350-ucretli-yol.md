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
- Belge "Bu bölümdeki tutarlara vergi dahil değildir." yazar. Belge e-fatura yerine geçmez. Vergi kararını finans sorumlusu verir.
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
- Stripe bir iadeyi sonradan başarısız sayabilir. Bu durumun kuralları aşağıdaki "Sonradan başarısız olan iade" bölümündedir.
- İade bildirimi ödeme bildiriminden önce gelebilir. Bu durumda iade hata kaydına yazılır ve haklar sonra açılır. Bu sıra da ayrı bir iş olarak çözülmeli.

### Sonradan başarısız olan iade

Bu kurallar 29 Aralık 2026 Salı günü kesinleşti. Ödeme sağlayıcısı bir iadeye önce "başarılı", sonra "başarısız" diyebilir. Bu durumda para müşteriye ulaşmamıştır.

- Para müşteriye borç olarak kalır. Sistem iade kaydını değiştirmez. Sistem yanına bir başarısız iade kaydı ekler. Kaydın adı `Idpass Refund Failure` olur.
- Sistem başarısız iadeyi iade edilen tutardan düşer.
- Kapanan ek hizmetler kapalı kalır. Müşteri aynı ayı yeniden ödese de ödemese de bu kural geçerlidir.
- Tam iade edilen ay boş kalır. Kurum sahibi o ayı yeni teklifle yeniden ödeyebilir. Yeni ödeme geçerlidir. Eski ödeme müşteriye borçtur.
- Kısmi iade başarısız olursa ay ödenmiş kalır. Yalnız iade edilemeyen tutar borç olur.
- Sistem tutarları bütün iade kayıtlarından hesaplar. Hesapta sağlayıcının verdiği saatleri kullanır. Bildirimlerin geliş sırası tutarları değiştirmez.
- Müşteriye gösterilen borcun vergisiz kısmı, bizde kalan vergisiz paradan büyük olmaz.
- Borç vergi dahildir. Ayrıntı aşağıdaki "Borcun vergisi" bölümündedir.
- Sistem yetkili için hata kaydına `refund-failed` uyarısı yazar. Başarısız iade kaydı "Open" durumunda durur.
- Müşteri borcu satış belgesinde görür. Teklif sayfası kurumun bütün açık borçlarını gösterir. Yeni teklif gelince eski borç kaybolmaz.
- Aynı bildirim iki kez gelirse sistem ikinci kayıt açmaz ve ikinci uyarı yazmaz.
- Başarısızlık bildirimi başarı bildiriminden önce gelebilir. Sistem borcu hemen kaydeder. Başarı bildirimi gelince sistem iade kaydını ekler. İadeler faturanın tamamına ulaşmışsa sistem ek hizmetleri o anda kapatır.
- Başarı bildirimi hiç gelmeyebilir. Bu durumda borç açık kalır ve ek hizmetler açık kalır. Yetkili ödemeyi kaydedince iade tamamlanır. İade tam iadeyse sistem ek hizmetleri o anda kapatır.

- Yerine yapılan yeni iadenin haberi, eski iadenin başarısızlık haberinden önce gelebilir. Sistem yeni iadeyi de saklar. İadelerin toplamı ödemeyi geçerse sistem `refund-too-large` uyarısı yazar. Başarısızlık haberi gelince tutarlar düzelir.
- Bu sırada iki kısmi iadenin toplamı faturaya eşit görünebilir. O anda sistem ek hizmetleri kapatır. Kapanan ek hizmet kendiliğinden açılmaz.
- Stripe başarısızlığı geç bir saatle bildirirse aynı durum oluşabilir. Tutarlar yine doğru kalır.
- Başarısızlık haberi ödeme haberinden önce gelirse sistem yalnız uyarı yazar. Bu sıra ayrı bir iş olarak çözülmeli.

#### Borcun vergisi

Bu karar 29 Aralık 2026 Salı günü verildi. Müşteri ödediği paranın tamamını alır. Vergi de buna dahildir.

- Örneğin iade 72 dolar, vergisi 14,40 dolar olabilir. O zaman borç 86,40 dolardır.
- Vergiyi müşteriye önce idpass öder. idpass bu tutarı sonra Paddle'dan ister. Paddle geri vermezse gider idpass'ta kalır.
- Paddle'ın belgelerinde bu durum için bir kural bulunamadı. Bu bizim kararımızdır, Paddle'ın kuralı değildir.
- Sistem vergiyi Paddle'ın iade bildirimindeki `tax` alanından alır. Stripe ödemesine vergi eklenmez. Bu yüzden Stripe borcunda vergi yoktur.
- Müşteri borcu vergi dahil görür. Sayfa vergi tutarını ayrıca yazar. Faturanın diğer tutarları vergisiz kalır.
- Yeni bir iade borcun bir kısmını öderse borcun vergisi de azalır. Sistem yalnız bildirimde yazan vergiyi düşer.
- Yeni iadenin vergisi bilinmiyorsa müşteri yalnız borcun bilinen vergisiz kısmını görür. Sayfa verginin incelendiğini yazar. Yetkili Paddle'a bakar ve gerçek tutarla borcu kapatır.
- İade yalnız vergi olabilir. Sistem o zaman yalnız borcun vergisini azaltır.
- Aynı faturada birden çok başarısız iade olabilir. Sistem dönen verginin hangi borca ait olduğunu bilemeyebilir. O zaman da sayfa kesin vergi yazmaz ve kaydı yetkiliye bırakır.
- Satış belgesi, vergisi bilinen her iadenin vergi dahil tutarını da yazar.
- Her iade kendi vergisini sente yuvarlar. Bu yüzden sistem her ek kayıt için 1 sent farkı kabul eder.

Bildirimde vergi yoksa ya da toplam tutmuyorsa sistem vergiyi tahmin etmez. Sistem iadeyi yine sayar ve `refund-tax-unknown` uyarısı yazar. İade sonradan başarısız olursa yetkili vergiyi Paddle'dan bakıp girer. Yetkili vergiyi girmeden borç açılmaz.

#### Yetkili borcu nasıl kapatır?

1. Yetkili parayı müşteriye başka bir yoldan gönderir. Sistem para göndermez.
2. Yetkili `idpass_cloud.payments.settle_refund` ucunu çağırır. Bu ucu yalnız sistem yöneticisi kullanabilir.
3. Yetkili `refund` alanına başarısız iadenin numarasını yazar.
4. Yetkili `sent_cents` alanına ayrıca gönderdiği tutarı vergi dahil yazar. Tutar sent olarak yazılır. Örneğin 86,40 dolar için `8640` yazar.
5. Yetkili borcun yalnız bir kısmını gönderdiyse `sent_tax_cents` alanını da doldurur. Bu alana gönderdiği paranın içindeki vergiyi yazar.
6. Yetkili `reference` alanına dekont numarasını yazar. Bu alana hesap ya da kart numarası yazılmaz.

Sistem sonucu bir kez kaydeder. Kayıt girilene kadar başarısız iade kaydı "Open" durumunda kalır.

Para sağlayıcının yeni bir iadesiyle de dönebilir. Sistem o iadeyi kendisi sayar. Bu durumda yetkili `sent_cents` alanına `0` yazar. `reference` alanına yeni iadenin numarasını yazar. Paranın bir kısmı yeni iadeyle, kalanı havaleyle dönebilir. O zaman yetkili yalnız havale tutarını yazar.

Sistem kaydı şu durumlarda reddeder:

- Gönderilen tutar borçtan büyüktür.
- İade edilen vergisiz toplam, ödenen vergisiz tutarı geçer.
- Yetkili borcun bir kısmını göndermiştir ve içindeki vergiyi yazmamıştır.
- Yazılan vergi borcun vergisinden büyüktür.
- Aynı dekont numarası aynı faturanın başka bir borcu için yazılmıştır.
- Borcun kalanı aynı faturanın başka bir kaydında görünmez.
- Dekont numarası boştur ya da 140 karakterden uzundur.
- Dekont numarasında `<`, `>` ya da satır sonu vardır.

Tek havale aynı faturanın iki borcunu birden ödeyebilir. Yetkili her borç için o borca düşen tutarı yazar. İkinci borçta dekont numarasının sonuna `/2`, üçüncü borçta `/3` ekler.

Sistem yeni bir iadenin hangi borcu ödediğini kendisi bilemez. `0` tutarla kapatmadan önce yetkili iki iadeyi karşılaştırmalıdır.

Bir borç havaleyle ödendikten sonra sağlayıcıdan da tam iade yapılabilir. Bu, fazla ödemedir. Sistem `refund-too-large` uyarısı yazar ve tutarı değiştirmez. Yetkili bu durumu elle inceler.

Yerine yapılan iade de başarısız olabilir. O zaman iki açık kayıt olur. Yetkili eski kaydı `0` tutarla kapatır. Yeni kayıt açık kalır. Kısmi iadede müşteri bu kayda kadar iki tutarın toplamını görür. Sistem iki iadenin aynı para olduğunu kendisi bilemez.

Bu işin panelde ayrı bir düğmesi yoktur.

#### Yetkili Paddle'daki başarısız iadeyi nasıl kaydeder?

Paddle bu haberi sisteme göndermez. Haber yetkiliye başka yoldan gelir. Örneğin Paddle yetkiliye e-posta yazar. Yetkili o zaman borcu elle açar.

Yetkili önce bu kaydı girer. Paddle'da yeni iade gerekiyorsa onu kayıttan sonra yapar. Yeni iade önce yapılırsa sistem ek hizmetleri yanlışlıkla kapatabilir.

1. Yetkili Paddle'daki iadenin gerçekten başarısız olduğunu doğrular.
2. Yetkili `idpass_cloud.payments.report_refund_failure` ucunu çağırır. Bu ucu yalnız sistem yöneticisi kullanabilir.
3. Yetkili `refund` alanına Paddle iade numarasını yazar. Numara `adj_` ile başlar.
4. Yetkili `document` alanına müşterinin satış belgesi numarasını yazar. Numara `IDP-` ile başlar.
5. Yetkili `amount_cents` alanına vergi dahil iade tutarını sent olarak yazar. Paddle bu tutara `total` der.
6. Yetkili `failed_on` alanına başarısızlığın gününü yazar. Örneğin `2026-12-29` yazar.
7. Yetkili `reference` alanına Paddle mesajının ya da destek kaydının numarasını yazar.
8. Sistem verginin kayıtta olmadığını söylerse yetkili `tax_cents` alanını da doldurur. Bu alana Paddle'daki vergi tutarını yazar.

Sistem borcu açar ve kaydı giren kişiyi saklar. Bundan sonra Stripe'taki kurallar aynen geçerlidir. Yetkili parayı gönderince borcu `settle_refund` ucuyla kapatır.

Sistem kaydı şu durumlarda reddeder:

- Bu numarayla kayıtlı bir Paddle iadesi yoktur.
- Satış belgesi numarası bu iadeye ait değildir.
- Tutar, iade kaydındaki vergi dahil tutardan farklıdır.
- İadenin vergisi kayıtta yoktur ve yetkili vergiyi yazmamıştır.
- Yazılan vergi kayıttaki vergiden farklıdır.
- Gün iadeden öncedir ya da gelecektedir.
- Mesaj numarası boştur ya da 140 karakterden uzundur.
- Mesaj numarasında `<`, `>` ya da satır sonu vardır.

Aynı iade ikinci kez girilirse sistem yeni kayıt açmaz. Stripe iadeleri bu yolla girilmez. Stripe haberi kendisi gönderir.

Yanlış açılan borcu geri alan bir yol yoktur. Bu yüzden yetkili kayıttan önce Paddle'daki iadeyi kontrol etmelidir.

#### Sağlayıcıların belgeleri ne diyor?

Belgeler 29 Aralık 2026 Salı günü okundu.

- [Stripe](https://docs.stripe.com/refunds) başarısız iadeyi `refund.failed` ile bildirir. İadenin durumu `failed` olur. Banka parayı Stripe'a geri gönderir. Stripe satıcıya parayı başka yoldan ödemesini söyler.
- Sistem olay adına değil, iadenin durumuna bakar. Bu yüzden `refund.updated` içindeki `failed` durumu da aynı sonucu verir.
- [Stripe](https://docs.stripe.com/webhooks) bildirimlerin sırasını garanti etmez. Aynı bildirim birden çok kez gelebilir.
- Satıcı bir iadeyi Stripe'ın kendi sayfasında iptal edebilir. Durum `canceled` olur. Sistem bu durumda yalnız uyarı yazar. Tutarlar değişmez. Bu durumun kuralı henüz yok.
- [Paddle](https://developer.paddle.com/webhooks/adjustments/adjustment-updated) `approved` durumunu son durum sayar. Paddle belgeleri sonradan başarısız olan iade için bir bildirim anlatmıyor.
- Bu yüzden sistem Paddle'daki başarısız iadeyi kendiliğinden öğrenemez. Paddle bunu başka yoldan haber verirse yetkili borcu elle açar.
- Paddle `reversed` durumunu itiraz ve alacak kayıtları için anlatıyor. İade için anlatmıyor. Bir iade `reversed` olursa sistem yalnız uyarı yazar.

#### Kurulum notu

Stripe'taki bildirim adresi `refund.failed` olayını da dinlemelidir. Yeni alanlar ve yeni kayıt türü için `bench migrate` çalışmalıdır. Vergi alanından önce kaydedilen Paddle iadelerinin vergisi bilinmiyor sayılır. Vergi alanından önce açılan Paddle borçlarında vergi 0 görünür. Bu borçların vergisi sonradan yazılamaz. Kurulumdan önce açık Paddle borcu olmadığı denetlenmelidir. Stripe'ın `amount_refunded` alanının başarısız iadeden sonra düştüğü belgede yazmıyor. Düşmezse ödeme dökümü `refunded` farkını gösterir.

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
