# IP-U01 karar taslağı: satış koşulları

Bu belge IP-U01 görevinin karar iskeletidir. Belgeyi bir ajan hazırladı.

Ürün sahibi fiyatları 25 Aralık 2026 Cuma günü onayladı. Onaylanan fiyatlar sitedeki ve koddaki değerlerdir. Satış ülkeleri, teklif süresi, iade koşulu ve yürürlük tarihi henüz karara bağlanmadı. Vergi ve iade kararını finans sorumlusu verir.

## Bu belge neyi çözer?

Site, teklif ve sözleşme aynı fiyat sürümünü taşımalı. Bu belge ürün sahibinin onaylayacağı alanları tek yerde toplar.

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

## Ürün sahibinin dolduracağı alanlar

| Alan | Karar | Not |
| --- | --- | --- |
| Fiyat sürümünün adı | 2026-12 | Site, teklif ve sözleşme bu adı taşır. |
| Satış ülkeleri | | |
| Para birimi | ABD doları | Site ve kod bugün bu para birimini kullanır. |
| Ücretsiz hesap sınırı | 10.000 hesap | |
| Sınırın üstündeki her 1.000 hesabın fiyatı | 2 ABD doları | |
| Marka ekranı fiyatı | 19 ABD doları | |
| Her kurumsal bağlantının fiyatı | 49 ABD doları | |
| Vergi gösterimi | KDV hariç | Site bugün "KDV dahil değildir" yazar. Finans sorumlusu denetler. |
| Fatura dönemi | Aylık | Site aylık tutar hesaplar. |
| Teklifin geçerlilik süresi | | |
| İade koşulu | | |
| Ödeme sağlayıcısı | Stripe | Kod Stripe ile çalışır. Deneme hesabı açıldı. |
| Yürürlük tarihi | | |

## Onaydan sonra kim ne yapar?

1. Ürün sahibi bu tabloyu doldurur ve onaylar.
2. Finans sorumlusu vergi gösterimini ve iade koşulunu denetler.
3. Bir geliştirici kodu ve siteyi aynı değerlere getirir. Bu iş ayrı bir PR'dır.
4. Ürün sahibi sözleşme metnini aynı fiyat sürümüyle yayımlar.

Sözleşme metni ve vergi kuralı hukuki konudur. Bu belge hukuki görüş vermez.

## Onay kaydı

| Karar | Onaylayan rol | Tarih | Fiyat sürümü |
| --- | --- | --- | --- |
| Fiyatlar | Ürün sahibi | 25 Aralık 2026 Cuma | 2026-12 |
| Vergi ve iade | Finans sorumlusu | | |
