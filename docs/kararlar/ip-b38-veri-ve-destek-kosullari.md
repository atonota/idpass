# IP-B38 karar taslağı: veri ve destek koşulları

Bu belge IP-B38 görevinin karar taslağıdır. Belgeyi bir ajan hazırladı.

Bu belge bir taslaktır. Ürün sahibi onaylamadan koşullar müşteriye gösterilmez.

## Bu belge neyi çözer?

Müşteri girişten önce geçerli koşulları okuyabilmeli. Bu belge ürün sahibinin denetleyeceği beş listeyi hazırlar:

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

Realm dosyasına göre şu olaylar kaydedilir: giriş, hatalı giriş, belirteç yenileme, e-posta değişikliği ve doğrulama e-postası. Belirteç, uygulamaya verilen kısa süreli giriş kanıtıdır.

Kullanıcı kendi verisini dosya olarak alabilir. Dosyada kullanıcı adı, e-posta, ad, soyad ve uygulama izinleri bulunur. Parola ve anahtar dosyaya girmez. Kod `account/export.mjs` dosyasındadır.

## 2. Saklama süreleri

| Veri | Bugünkü süre | Kaynak | Öneri |
| --- | --- | --- | --- |
| Giriş olayları | 7 gün | Realm dosyası | Ürün sahibi belirler |
| Hesap verisi | Hesap silinene kadar | Keycloak davranışı | Ürün sahibi onaylar |
| Kurum kayıtları | Kurumun onayladığı süre | `cloud/retention-policy.mjs` | Kurum belirler, en çok 3650 gün |
| Yedekler | Kural yok | IP-B62 | IP-B62 ile birlikte belirlenir |

## 3. Silme yolu

- Kullanıcı kendi hesabının silinmesini ister. Talep doğrulanır. Kullanıcı bir süre içinde vazgeçebilir. Kod `deletion-requests.mjs` dosyasındadır.
- Kurumun onaylı saklama süresi dolunca kayıt silinir. Onaylı süre yoksa hiçbir kayıt silinmez.
- Yedekteki veri, yedeğin saklama süresi dolunca silinir. Bu süre henüz belirlenmedi.

Ürün sahibi vazgeçme süresini belirler.

## 4. Alt veri işleyenler

Sitedeki alt veri işleyen listesi örnek içeriktir. Listedeki şirket adları uydurmadır. Gerçek liste şöyledir:

| Görev | Şirket | Kanıt |
| --- | --- | --- |
| Giriş sunucusunu barındırma | Hetzner | Canlı sunucu kaydı |
| E-posta gönderimi | Resend, Avrupa bölgesi | Canlı e-posta ayarı |
| Alan adının DNS kayıtları | Cloudflare | Canlı DNS kaydı |
| Sitenin yayını | GitHub Pages | Sitenin yayın ayarı |

Resend ve Cloudflare kişisel veriye dokunur. Örneğin Resend alıcının e-posta adresini görür. Bu iki şirketle veri işleme sözleşmesi gerekir. Sözleşmenin durumunu ürün sahibi denetler.

## 5. Destek

- Teknik sorular `atonota/idpass` deposunda konu olarak açılır. Konu herkese açıktır.
- Güvenlik açığı depodaki gizli bildirim kanalıyla gelir. Kanal açıktır.
- Sitedeki destek planları ve yanıt süreleri örnek içeriktir. Süreleri IP-E11 kararı belirler.

## Ülke ve kullanım kapsamı

Onaysız ülke veya kullanım kapsamı açılmaz. Ürün sahibi iki soruyu yanıtlar:

1. Ürün hangi ülkelerdeki müşterilere sunulur?
2. Ürün hangi işlerde kullanılamaz? Örneğin çocuklara yönelik hizmetler kapsam dışında mı?

## Ürün sahibinin işi

1. Veri listesini denetleyin.
2. Saklama sürelerini belirleyin.
3. Vazgeçme süresini belirleyin.
4. Gerçek alt veri işleyen listesini onaylayın.
5. Sözleşmelerin durumunu denetleyin.
6. Ülke ve kullanım kapsamını yazın.

## Onay kaydı

| Konu | Karar | Onaylayan rol | Tarih |
| --- | --- | --- | --- |
| Veri listesi | | Ürün sahibi | |
| Saklama süreleri | | Ürün sahibi | |
| Silme yolu | | Ürün sahibi | |
| Alt veri işleyenler | | Ürün sahibi | |
| Destek | | Ürün sahibi | |
| Ülke ve kullanım kapsamı | | Ürün sahibi | |
