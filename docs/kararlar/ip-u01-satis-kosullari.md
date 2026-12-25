# IP-U01 karar taslağı: satış koşulları

Bu belge IP-U01 görevinin karar iskeletidir. Belgeyi bir ajan hazırladı.

Bu belge bir taslaktır. Fiyat alanları bilerek boş bırakıldı. Ürün sahibi doldurur. Taslak fiyatla tahsilat yapılamaz.

## Bu belge neyi çözer?

Site, teklif ve sözleşme aynı fiyat sürümünü taşımalı. Bu belge ürün sahibinin onaylayacağı alanları tek yerde toplar.

## Bugünkü durum

- Site fiyatları ABD doları olarak gösterir. Site "KDV dahil değildir" yazar. Ürün sayfası bu fiyatları taslak sayar.
- Kod aynı değerleri taşır. Kod `cloud/quote.mjs` dosyasındadır. Dosyanın ilk satırı fiyatları "onaylı" diye anar. Bu onayın kaydı bulunamadı.
- Site ile kodda bugün şu değerler durur:

| Kalem | Sitedeki ve koddaki değer |
| --- | --- |
| Ücretsiz hesap sınırı | 10.000 hesap |
| Sınırın üstündeki her 1.000 hesap | 2 ABD doları |
| Marka ekranı | 19 ABD doları |
| Her kurumsal bağlantı | 49 ABD doları |

Bu değerler karar değildir. Ürün sahibi onaylamazsa site ve kod birlikte değişir.

## Kodun koyduğu kurallar

- Ücretli plan yalnız yönetici fiyat sürümünü kabul edince başlar. Kod `cloud/consent.mjs` dosyasındadır.
- Kabulde fiyat sürümü, tutar ve para birimi kaydedilir. Eski sürümün kabulü yeni tarifeyi başlatmaz.
- Süresi dolan teklif onaylanamaz. Kural `control/tests/test_id_208.py` testindedir.

## Ürün sahibinin dolduracağı alanlar

| Alan | Karar | Not |
| --- | --- | --- |
| Fiyat sürümünün adı | | Örneğin "2027-01". Site, teklif ve sözleşme bu adı taşır. |
| Satış ülkeleri | | |
| Para birimi | | |
| Ücretsiz hesap sınırı | | |
| Sınırın üstündeki her 1.000 hesabın fiyatı | | |
| Marka ekranı fiyatı | | |
| Her kurumsal bağlantının fiyatı | | |
| Vergi gösterimi | | Örneğin "KDV hariç" ya da "KDV dahil" |
| Fatura dönemi | | Örneğin aylık |
| Teklifin geçerlilik süresi | | |
| İade koşulu | | |
| Ödeme sağlayıcısı | | |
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
| Fiyatlar | Ürün sahibi | | |
| Vergi ve iade | Finans sorumlusu | | |
