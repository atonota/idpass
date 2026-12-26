# IP-B38 kararı: veri ve destek koşulları

Bu belge IP-B38 görevinin kararıdır. Belgeyi bir ajan hazırladı.

Ürün sahibi bu kararı 25 Aralık 2026 Cuma günü onayladı. Müşteriye yalnız bu belgedeki koşullar gösterilir.

Proje kuralı D-10 kararları ajana bırakır. Kaynakta değer yoksa ajan en güvenli ve en yalın seçeneği seçti. Bu değerler tabloda "D-10 gereği ajan seçti" diye işaretlidir.

## Bu belge neyi çözer?

Müşteri girişten önce geçerli koşulları okuyabilmeli. Bu belge beş listeyi karara bağlar:

1. Hangi veriler tutulur?
2. Veriler ne kadar saklanır?
3. Veri nasıl silinir?
4. Hangi alt veri işleyenler çalışır?
5. Destek nasıl verilir?

## 1. Tutulan veriler

Bu liste canlı realm dosyasından ve depodaki koddan çıkarıldı.

| Veri | Nerede durur? | Neden gerekir? |
| --- | --- | --- |
| Kullanıcı adı ve e-posta | Keycloak veritabanı | Giriş ve hesap kurtarma |
| Ad ve soyad | Keycloak veritabanı | Hesap ekranında gösterim |
| E-postanın doğrulandığı bilgisi | Keycloak veritabanı | Hesabın sahibini kanıtlama |
| Parolanın özeti | Keycloak veritabanı | Giriş. Parolanın kendisi saklanmaz. |
| İkinci adım kayıtları | Keycloak veritabanı | Örneğin doğrulama uygulaması ve kurtarma kodları |
| Oturum kayıtları | Keycloak veritabanı | Açık oturumu sürdürme |
| Giriş olayları | Keycloak veritabanı | Güvenlik ve arıza inceleme |
| Uygulama izinleri | Keycloak veritabanı | Kullanıcının hangi uygulamaya izin verdiği |

Realm dosyasına göre beş olay kaydedilir. Bunlar giriş, hatalı giriş, belirteç yenileme, e-posta değişikliği ve doğrulama e-postasıdır. Belirteç, uygulamaya verilen kısa süreli giriş kanıtıdır.

Kullanıcı kendi verisini dosya olarak alabilir. Dosyada kullanıcı adı, e-posta, ad, soyad ve uygulama izinleri bulunur. Parola ve anahtar dosyaya girmez. Kod `account/export.mjs` dosyasındadır.

Karar şudur. Veri listesi bu tablodaki gibidir. Listeye yeni veri ancak yeni bir kararla girer.

## 2. Saklama süreleri

Proje sahibi 26 Aralık 2026 Cumartesi günü giriş olaylarının süresini değiştirdi. Eski süre 7 gündü. Yeni süre 25 aydır. 5651 sayılı kanun giriş kaydında IP adresini ve zamanı ister. Giriş olayı IP adresini ve zamanı tutar. Parola, kod ve belirteç giriş olayına girmez.

| Veri | Süre | Kaynak |
| --- | --- | --- |
| Giriş olayları | 25 ay | `keycloak.json` dosyasındaki `eventsExpiration` değeri 65836800 saniyedir. Bu süre 762 gündür. |
| Hesap verisi | Hesap silinene kadar | Keycloak davranışı |
| Kurum kayıtları | Kurumun onayladığı süre, en çok 3650 gün | `cloud/retention-policy.mjs` ve `retention.mjs` |
| Yedekler | IP-B62 yedek kuralına bağlı | IP-B62 |

Karar şudur. Saklama süreleri bu tablodaki gibidir. Kurum süre onaylamazsa kurum kayıtları silinmez.

## 3. Silme yolu

- Kullanıcı kendi hesabının silinmesini ister. Talep doğrulanır. Kullanıcı 14 gün içinde vazgeçebilir. Kod `deletion-requests.mjs` dosyasındadır.
- Vazgeçme süresi bitince hesap silinir. Koruma kararı varsa hesap silinmez. Kod `deletion.mjs` dosyasındadır.
- Kurumun onaylı saklama süresi dolunca kayıt silinir. Onaylı süre yoksa hiçbir kayıt silinmez.
- Yedekteki veri, yedeğin saklama süresi dolunca silinir. Bu süreyi IP-B62 kuralı verir.

Karar şudur. Vazgeçme süresi 14 gündür. Bu değer IP-E11 kararında da aynıdır.

## 4. Alt veri işleyenler

Sitedeki alt veri işleyen listesi örnek içerikti. Listedeki şirket adları uydurmaydı. Gerçek liste şöyledir:

| Görev | Şirket | Kanıt |
| --- | --- | --- |
| Giriş sunucusunu barındırma | Hetzner | Canlı sunucu kaydı |
| E-posta gönderimi | Resend, Avrupa bölgesi | Canlı e-posta ayarı |
| Alan adının DNS kayıtları | Cloudflare | Canlı DNS kaydı |
| Sitenin yayını | GitHub Pages | Sitenin yayın ayarı |

Resend ve Cloudflare kişisel veriye dokunur. Örneğin Resend alıcının e-posta adresini görür. Bu iki şirketle veri işleme sözleşmesi gerekir.

Karar şudur. Gerçek liste bu tablodaki gibidir. Site aynı listeyi gösterir. Site yalnız barındırma şirketinin adını yazmaz. Sitenin bir kuralı altyapı şirketlerinin adını yasaklar. Site bu satırda "Almanya'daki veri merkezi işletmecisi (AB)" yazar. Her şirketin hazır veri işleme sözleşmesi kullanılır. Sözleşmenin kabul kaydı bu depoda yoktur. Bu yüzden site sözleşmenin imzalandığını yazmaz.

### Sözleşmelerin açık koşulları

Bir ajan iki şirketin açık sözleşme sayfalarını 25 Aralık 2026 Cuma günü okudu. Ajan şirket hesaplarına girmedi.

| Konu | Resend | Cloudflare |
| --- | --- | --- |
| Sözleşme şirketi | Plus Five Five, Inc., ABD | Cloudflare, Inc., ABD |
| Sözleşmenin sürümü | 31 Aralık 2025 tarihli | 6.4 sürümü, 3 Nisan 2026 tarihli |
| Sözleşme nasıl başlar? | Kullanım koşulları kabul edilince başlar. Ücretsiz planda da geçerlidir. | Kullanım koşulları kabul edilince başlar. |
| AB verisinin aktarımı | AB standart sözleşme maddeleri. Şirket AB ile ABD veri çerçevesine kayıtlıdır. | AB standart sözleşme maddeleri. Şirket AB ile ABD veri çerçevesine kayıtlıdır. |
| İhlal bildirimi | Gecikmeden bildirir. Kesin süre yazmaz. | Gecikmeden bildirir. Kesin süre yazmaz. |
| Yeni alt şirket | 14 gün önceden bildirir. | 30 gün önceden duyurur. İtiraz süresi 10 gündür. |
| Hesap kapanınca | Veriyi 90 gün içinde siler. | Okunan bölümde süre yoktu. |

Kaynaklar şu sayfalardır:

- `https://resend.com/legal/dpa`
- `https://resend.com/legal/subprocessors`
- `https://www.cloudflare.com/cloudflare-customer-dpa/`
- `https://www.cloudflare.com/terms/`

Ajan Cloudflare sözleşmesinin sonunu tam okuyamadı. O bölümdeki bilgiler doğrulanmadı. Cloudflare'in yeni kullanım koşulları 15 Ocak 2027 Cuma günü yürürlüğe girecek. Ajan yeni koşulları okumadı.

Bu denetim üç çelişki buldu:

1. Sitenin veri işleme sayfası ihlali 24 saat içinde bildirmeyi söz veriyordu. İki şirket kesin süre vermez. Kullanıcı sözün "gecikmeden" olmasına karar verdi. Site bu değişikliği atonota/idpass.dev#10 ile alır.
2. Site yeni alt veri işleyeni 30 gün önceden duyurmayı söz verir. Resend kendi alt şirketlerini yalnız 14 gün önceden bildirir.
3. Site listede "Resend" adını yazar. Sözleşmedeki şirket adı "Plus Five Five, Inc." olur.

Cloudflare yalnız DNS kayıtlarını tutar. DNS kayıtları kişisel veri taşımaz. Bu yüzden Cloudflare'in listede kalması ayrıca karar ister.

Hesap sahibi iki bilgiyi kendi hesabından denetlemeli:

1. Hesap hangi şirket adına açıldı?
2. Hesapta hangi koşul sürümü kabul edildi?

## 5. Destek

- Teknik sorular `atonota/idpass` deposunda konu olarak açılır. Konu herkese açıktır.
- Güvenlik açığı depodaki gizli bildirim kanalıyla gelir. Kanal açıktır.
- Öncelikli destek hakkı olan kurum destek talebi açar. Kod `cloud/support.mjs` dosyasındadır.
- Sitedeki destek planları ve yanıt süreleri örnek içeriktir. IP-E11 kararı yanıt süresi sözü vermez.

Karar şudur. Destek bu kanallarla verilir. Yanıt süresi sözü verilmez.

## 6. Ülke ve kullanım kapsamı

Onaysız ülke veya kullanım kapsamı açılmaz.

Karar şudur:

- Ürün Türkiye'deki, Avrupa Birliği ülkelerindeki ve Birleşik Krallık'taki müşterilere sunulur.
- Ürün yalnız şirketlere ve kurumlara satılır. Ürün tüketiciye satılmaz.
- Ürün çocuklara yönelik hizmetlerde kullanılmaz.

## Soruların ve işlerin yanıtları

| Soru ya da iş | Yanıt | Kaynak |
| --- | --- | --- |
| Veri listesini denetleyin. | Liste 1. bölümdeki gibi onaylandı. | `keycloak.json` ve `account/export.mjs` |
| Saklama sürelerini belirleyin. | Giriş olayları 25 ay saklanır. Hesap verisi hesap silinene kadar saklanır. Kurum kayıtları kurumun onayladığı süre kadar saklanır. Yedek süresi IP-B62 kuralına bağlıdır. | `keycloak.json`, `cloud/retention-policy.mjs`, IP-B62 |
| Vazgeçme süresini belirleyin. | 14 gün | D-10 gereği ajan seçti. Kodda varsayılan süre yoktur. |
| Gerçek alt veri işleyen listesini onaylayın. | Hetzner, Resend, Cloudflare ve GitHub Pages onaylandı. | Canlı sunucu, e-posta, DNS ve site yayın kayıtları |
| Sözleşmelerin durumunu denetleyin. | Her şirketin hazır veri işleme sözleşmesi kullanılır. Site imza sözü vermez. | D-10 gereği ajan seçti. Depoda sözleşme kaydı yoktur. |
| 1. Ürün hangi ülkelerdeki müşterilere sunulur? | Türkiye, Avrupa Birliği ülkeleri ve Birleşik Krallık | D-10 gereği ajan seçti. Sitenin dilleri Türkçe, İngiliz İngilizcesi ve Almancadır. Sitedeki yasal metinler KVKK ve GDPR'ı anar. |
| 2. Ürün hangi işlerde kullanılamaz? | Çocuklara yönelik hizmetlerde kullanılamaz. Ürün tüketiciye satılmaz. | D-10 gereği ajan seçti. Çocuk örneği bu belgenin sorusundadır. |

## Ajanın seçtiği değerlerin gerekçesi

**Vazgeçme süresi 14 gündür.** Kullanıcı yanlışlıkla verdiği talebi bu sürede geri alabilir. Süre kısa olduğu için hesap uzun süre bekletilmez.

**Site sözleşme imzası yazmaz.** Depoda sözleşmenin kabul kaydı yoktur. Kanıtı olmayan söz müşteriyi yanıltır.

**Satış ülkeleri üç bölgedir.** Site bu bölgelerin dillerinde yazılıdır. Sitedeki yasal metinler bu bölgelerin veri koruma kurallarını anar. Başka ülke yeni bir kararla açılır.

**Ürün yalnız şirketlere ve kurumlara satılır.** Ürünü kurum yöneticisi yönetir. Tüketici satışı ayrı yasal koşullar ister. Bu koşullar için hazır metin yoktur.

**Ürün çocuklara yönelik hizmetlerde kullanılmaz.** Çocukların verisi daha sıkı kurallara bağlıdır. Bu kurallar için hazır bir akış yoktur.

## Onay kaydı

| Konu | Karar | Onaylayan rol | Tarih |
| --- | --- | --- | --- |
| Veri listesi | 1. bölümdeki liste | Ürün sahibi | 25 Aralık 2026 Cuma |
| Saklama süreleri | Giriş olayları 25 ay (26 Aralık 2026 Cumartesi günkü kararla). Hesap verisi hesap silinene kadar. Kurum kayıtları kurumun onayladığı süre, en çok 3650 gün. Yedekler IP-B62 kuralına bağlı. | Ürün sahibi | 25 Aralık 2026 Cuma |
| Silme yolu | Vazgeçme süresi 14 gün (D-10 gereği ajan seçti) | Ürün sahibi | 25 Aralık 2026 Cuma |
| Alt veri işleyenler | Hetzner, Resend, Cloudflare, GitHub Pages | Ürün sahibi | 25 Aralık 2026 Cuma |
| Sözleşmeler | Hazır veri işleme sözleşmeleri kullanılır. Site imza sözü vermez (D-10 gereği ajan seçti). | Ürün sahibi, hukuk sorumlusu yerine (D-10) | 25 Aralık 2026 Cuma |
| Destek | Depoda konu, gizli güvenlik bildirimi ve öncelikli destek talebi. Yanıt süresi sözü verilmez. | Ürün sahibi | 25 Aralık 2026 Cuma |
| Ülke ve kullanım kapsamı | Türkiye, Avrupa Birliği ülkeleri ve Birleşik Krallık. Yalnız şirketlere ve kurumlara. Çocuklara yönelik hizmetler kapsam dışı (D-10 gereği ajan seçti). | Ürün sahibi, hukuk sorumlusu yerine (D-10) | 25 Aralık 2026 Cuma |
