# IP-E11 kararı: kurumsal hizmet taahhüdü

Bu belge IP-E11 görevinin kararıdır. Belgeyi bir ajan hazırladı.

Ürün sahibi bu kararı 25 Aralık 2026 Cuma günü onayladı. Müşteriye yalnız bu belgedeki sözler verilir.

Proje kuralı D-10 kararları ajana bırakır. Kaynakta değer yoksa ajan en güvenli ve en yalın seçeneği seçti. Bu değerler tabloda "D-10 gereği ajan seçti" diye işaretlidir.

## Bu belge neyi çözer?

Kurumsal müşteri beş konuda söz ister:

1. Veri nerede durur?
2. Kurum kendi kayıtlarını denetleyebilir mi?
3. Veri ne zaman ve nasıl silinir?
4. Kesinti olursa ne olur?
5. Destek nasıl ve ne kadar hızlı verilir?

Bu belge her konuda sitede yazanı anlatır. Sonra kodda ve canlıda bulunanı anlatır. En sonda verilen sözü yazar.

## Karşılaştırma

### 1. Veri konumu

Site, platformun Almanya'daki (AB) veri merkezlerinde çalıştığını yazar.

Canlı giriş sunucusu Hetzner'deki tek bir sunucuda çalışır. E-postayı Resend servisi gönderir. Resend'in Avrupa bölgesi seçildi. Alan adının DNS kayıtlarını Cloudflare yönetir.

Karar şudur. Veri konumu sözü "Almanya (AB)" olur. Resend ve Cloudflare alt veri işleyen listesine girer. Liste IP-B38 kararındadır.

### 2. Denetim

Sitedeki denetim raporu teklifi örnek içeriktir.

Kodda kurum yöneticisi kendi kurumunun giriş raporunu alır. Bu kod `cloud/report.mjs` dosyasındadır. Olay dışa aktarımı `event-export.mjs` dosyasındadır. Ayar denetimi `config-audit.mjs` dosyasındadır.

Realm dosyası giriş olaylarını 25 ay saklar. Canlı sunucu yeni süreyi DevOps geçişinden sonra uygular. Geçiş adımları [ID-P355 devir notundadır](../devir/id-p355-giris-kayitlari-25-ay.md). Canlı sunucu yönetici olaylarını da kaydeder.

Karar şudur. Kurum yöneticisine kendi giriş raporu ve olay dışa aktarımı sözü verilir. Dış denetim raporu sözü verilmez, çünkü böyle bir rapor yoktur.

### 3. Silme

Sitedeki silme ve yedek süreleri örnek içeriktir.

Kodda kurum bir saklama süresi onaylar. Süre en çok 3650 gündür. Onaylı süre yoksa hiçbir kayıt silinmez. Bu kod `cloud/retention-policy.mjs` dosyasındadır.

Kodda kullanıcı kendi hesabının silinmesini ister. Talepte bir vazgeçme süresi vardır. Bu kod `deletion-requests.mjs` dosyasındadır. Süreyi `cancelWindowMs` ayarı verir. Kodda varsayılan süre yoktur.

Karar şudur. Silme yolu sözü verilir. Vazgeçme süresi 14 gündür. Yedekteki verinin silinme süresi IP-B62 yedek kuralına bağlıdır.

### 4. Kesinti

Sitedeki çalışma ve kurtarma hedefleri örnek içeriktir.

Canlıda tek kopyalı kurulum vardır. Ölçülmüş bir çalışma oranı yoktur.

Karar şudur. Kesinti sözü IP-S01 ölçüm kaydına bağlıdır. Ölçüm gelmeden çalışma oranı sözü verilmez. Kesinti olunca müşteriye e-postayla haber verilir. Haber verme yolu IP-B63 provasıyla denenir.

### 5. Destek

Sitedeki destek planları, saatler ve yanıt süreleri örnek içeriktir. Örneğin site kritik arızaya 30 dakikada yanıt yazar.

Kodda öncelikli destek hakkı olan kurum destek talebi açar. Bu kod `cloud/support.mjs` dosyasındadır.

Canlıda teknik sorular `atonota/idpass` deposunda konu olarak açılır. Güvenlik açığı gizli bildirim kanalıyla gelir.

Karar şudur. Destek kanalları sözü verilir. Yanıt süresi sözü verilmez. Ölçülmüş bir destek nöbeti yoktur.

## Sertifika ve kapasite

- Sitedeki sertifikalar ve sızma testi örnek içeriktir. Bunların kanıtı yoktur.
- Sertifika sözü verilmez. Sitedeki örnek sertifika metni kaldırılır.
- Kodda ayrılmış sunucuya yönlendirme vardır. Kod `cloud/dedicated.mjs` dosyasındadır. Kapasite ölçümü yoktur. Ayrılmış sunucu sözü IP-S01 ölçümünden sonra verilir.

## Soruların yanıtları

| Soru | Yanıt | Kaynak |
| --- | --- | --- |
| 1. Veri konumu sözü "Almanya" mı, "Avrupa Birliği" mi olsun? | "Almanya (AB)" olsun. | Sitedeki güven merkezi "Almanya'daki veri merkezlerinde (AB)" yazar. Canlı sunucu Hetzner'dedir. |
| 2. Giriş olayları kaç gün saklansın? | 25 ay saklansın. | Proje sahibi eski 7 gün kararını 26 Aralık 2026 Cumartesi günü değiştirdi. `keycloak.json` dosyasındaki `eventsExpiration` değeri 65836800 saniyedir. Bu süre 762 gündür. |
| 3. Hesap silme talebinde vazgeçme süresi kaç gün olsun? | 14 gün olsun. | D-10 gereği ajan seçti. Kodda varsayılan süre yoktur. |
| 4. Kurumsal destek için yanıt süreleri ne olsun? | Yanıt süresi sözü verilmez. Destek kanalları sözü verilir. | D-10 gereği ajan seçti. Kanallar `cloud/support.mjs` dosyasında ve sitedeki destek sayfasındadır. |
| 5. Sitedeki örnek sertifika metni kaldırılsın mı? | Evet, kaldırılsın. | Bu belgenin önerisi. Sertifikanın kanıtı yoktur. |

## Ajanın seçtiği değerlerin gerekçesi

Ajan iki değeri D-10 gereği seçti.

**Vazgeçme süresi 14 gündür.** Kullanıcı yanlışlıkla verdiği talebi bu sürede geri alabilir. Süre kısa olduğu için hesap uzun süre bekletilmez. Bu değer IP-B38 kararında da aynıdır.

**Yanıt süresi sözü verilmez.** Destek nöbeti ve ölçülmüş yanıt süresi yoktur. Tutulamayan bir söz müşteriyi yanıltır. Kanallar ise bugün çalışır.

## Bu karardan sonraki işler

1. Bir geliştirici vazgeçme süresini kurulum ayarına yazar. Değer `cancelWindowMs: 1209600000` olur. Bu sayı 14 günün milisaniye karşılığıdır.
2. Bir geliştirici sitedeki örnek destek sürelerini kaldırır.
3. Bir geliştirici sitedeki örnek sertifika metnini kaldırır.
4. DevOps sorumlusu IP-S01 ölçümünü yapar. Kesinti sözü bu ölçümle yazılır.

## Onay kaydı

| Taahhüt | Karar | Onaylayan rol | Tarih | Ölçüm kaydı |
| --- | --- | --- | --- | --- |
| Veri konumu | Almanya (AB) | Ürün sahibi | 25 Aralık 2026 Cuma | |
| Denetim | Kurum yöneticisi kendi giriş raporunu ve olay dışa aktarımını alır. Dış denetim raporu sözü verilmez. | Ürün sahibi | 25 Aralık 2026 Cuma | |
| Silme | Giriş olayları 25 ay saklanır (26 Aralık 2026 Cumartesi günkü kararla). Vazgeçme süresi 14 gündür (D-10 gereği ajan seçti). Yedek süresi IP-B62 kuralına bağlıdır. | Ürün sahibi | 25 Aralık 2026 Cuma | |
| Kesinti | IP-S01 ölçüm kaydına bağlı | Ürün sahibi | 25 Aralık 2026 Cuma | IP-S01 |
| Destek | Depoda konu ve gizli güvenlik bildirimi kanalı verilir. Yanıt süresi sözü verilmez (D-10 gereği ajan seçti). | Ürün sahibi | 25 Aralık 2026 Cuma | |
| Sertifika | Sertifika sözü verilmez. | Ürün sahibi | 25 Aralık 2026 Cuma | |
