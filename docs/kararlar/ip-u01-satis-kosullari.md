# IP-U01 kararı: satış koşulları

Bu belge IP-U01 görevinin kararıdır. Belgeyi bir ajan hazırladı.

Ürün sahibi fiyatları 25 Aralık 2026 Cuma günü onayladı. Onaylanan fiyatlar sitedeki ve koddaki değerlerdir. Ürün sahibi kalan alanları da aynı gün onayladı. Kalan alanlar satış ülkeleri, teklif süresi, iade koşulu ve yürürlük tarihidir.

Proje kuralı D-10 kararları ajana bırakır. Kaynakta değer yoksa ajan en güvenli ve en yalın seçeneği seçti. Bu değerler tabloda "D-10 gereği ajan seçti" diye işaretlidir.

## Bu belge neyi çözer?

Site, teklif ve sözleşme aynı fiyat sürümünü taşımalı. Bu belge onaylanan alanları tek yerde toplar.

## Bugünkü durum

- Site fiyatları ABD doları olarak gösterir. Site "KDV dahil değildir" yazar.
- Kod aynı değerleri taşır. Kod `cloud/quote.mjs` dosyasındadır. Dosyanın ilk satırı fiyatları "onaylı" diye anar. Onayın kaydı bu belgenin onay tablosudur.
- Site ile kodda bugün şu değerler durur:

| Kalem | Sitedeki ve koddaki değer |
| --- | --- |
| Ücretsiz hesap sınırı | 10.000 hesap |
| Sınırın üstündeki her 1.000 hesap | 2 ABD doları |
| Marka ekranı | 19 ABD doları |
| Her kurumsal bağlantı | 49 ABD doları |

Ürün sahibi bu değerleri 25 Aralık 2026 Cuma günü onayladı. Fiyat değişirse site ve kod birlikte değişir.

## Kodun koyduğu kurallar

- Ücretli plan yalnız yönetici fiyat sürümünü kabul edince başlar. Kod `cloud/consent.mjs` dosyasındadır.
- Kabulde fiyat sürümü, tutar ve para birimi kaydedilir. Eski sürümün kabulü yeni tarifeyi başlatmaz.
- Süresi dolan teklif onaylanamaz. Kural `control/tests/test_id_208.py` testindedir.
- Teklifin bitiş zamanını fiyat hizmeti yazar. Kodda varsayılan süre yoktur. Kod `control/idpass_cloud/plan.py` dosyasındadır.
- İptal edilen ek hizmet ödenen dönemin sonuna kadar açık kalır. Sonraki dönemde bu hizmet için ücret alınmaz. Kod `cloud/cancel.mjs` dosyasındadır.
- Canlı ödeme yalnız ayrı bir onayla açılır. Kod `cloud/checkout.mjs` dosyasındadır.

## Onaylanan alanlar

| Alan | Karar | Not |
| --- | --- | --- |
| Fiyat sürümünün adı | 2026-12 | Site, teklif ve sözleşme bu adı taşır. |
| Satış ülkeleri | Türkiye, Avrupa Birliği ülkeleri ve Birleşik Krallık. Yalnız şirketlere ve kurumlara satılır. | D-10 gereği ajan seçti. Değer IP-B38 kararıyla aynıdır. |
| Para birimi | ABD doları | Site ve kod bugün bu para birimini kullanır. |
| Ücretsiz hesap sınırı | 10.000 hesap | `cloud/quote.mjs` |
| Sınırın üstündeki her 1.000 hesabın fiyatı | 2 ABD doları | `cloud/quote.mjs` |
| Marka ekranı fiyatı | 19 ABD doları | `cloud/quote.mjs` |
| Her kurumsal bağlantının fiyatı | 49 ABD doları | `cloud/quote.mjs` |
| Vergi gösterimi | KDV hariç | Site bugün "KDV dahil değildir" yazar. Ürün sahibi bu satırı finans sorumlusu yerine onayladı. |
| Fatura dönemi | Aylık | Site aylık tutar hesaplar. |
| Teklifin geçerlilik süresi | 7 gün | D-10 gereği ajan seçti. Kodda varsayılan süre yoktur. |
| İade koşulu | Ödenen dönem için iade yapılmaz. İptal edilen hizmet dönem sonuna kadar açık kalır. Yanlış alınan tutar geri ödenir. | Dönem sonu kuralı `cloud/cancel.mjs` dosyasındadır. İade kuralını D-10 gereği ajan seçti. |
| Ödeme sağlayıcısı | Stripe | Kod Stripe ile çalışır. Deneme hesabı açıldı. |
| Yürürlük tarihi | 25 Aralık 2026 Cuma | D-10 gereği ajan seçti. Site ve kod bu fiyatları bugün taşır. |

## Ajanın seçtiği değerlerin gerekçesi

**Satış ülkeleri üç bölgedir.** Site bu bölgelerin dillerinde yazılıdır. Sitedeki yasal metinler bu bölgelerin veri koruma kurallarını anar. Başka ülke yeni bir kararla açılır.

**Ürün yalnız şirketlere ve kurumlara satılır.** Tüketici satışı ayrı yasal koşullar ister. Bu koşullar için hazır metin yoktur.

**Teklif 7 gün geçerlidir.** Hesap sayısı her gün değişebilir. Kısa süre teklifi gerçek sayıya yakın tutar. Yönetici süre dolunca yeni teklif ister.

**Ödenen dönem için iade yapılmaz.** Kod iptalde hizmeti dönem sonuna kadar açık tutar. Müşteri ödediği dönemi kullanır. Yanlış alınan tutarın geri ödenmesi müşteriyi korur.

**Yürürlük tarihi onay günüdür.** Site ve kod bu fiyatları bugün gösterir. Fiyat sürümünün adı da aralık ayını taşır. Canlı ödeme ise ayrı onay gelmeden açılmaz.

## Onaydan sonra kim ne yapar?

1. Bir geliştirici teklifin bitiş zamanını fiyat hizmetinde 7 gün olarak ayarlar.
2. Bir geliştirici satış ülkelerini ve iade koşulunu siteye yazar. Bu iş ayrı bir PR'dır.
3. Ürün sahibi sözleşme metnini aynı fiyat sürümüyle yayımlar.

Sözleşme metni ve vergi kuralı hukuki konudur. Bu belge hukuki görüş vermez.

## Onay kaydı

| Karar | Onaylayan rol | Tarih | Fiyat sürümü |
| --- | --- | --- | --- |
| Fiyatlar | Ürün sahibi | 25 Aralık 2026 Cuma | 2026-12 |
| Satış ülkeleri, teklif süresi ve yürürlük tarihi | Ürün sahibi | 25 Aralık 2026 Cuma | 2026-12 |
| Vergi ve iade: KDV hariç gösterim, ödenen dönem için iade yok | Ürün sahibi, finans sorumlusu yerine (D-10) | 25 Aralık 2026 Cuma | 2026-12 |
