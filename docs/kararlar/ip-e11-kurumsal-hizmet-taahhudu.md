# IP-E11 karar taslağı: kurumsal hizmet taahhüdü

Bu belge IP-E11 görevinin karar taslağıdır. Belgeyi bir ajan hazırladı.

Bu belge bir taslaktır. Ürün sahibi onaylamadan hiçbir taahhüt müşteriye verilmez.

## Bu belge neyi çözer?

Kurumsal müşteri beş konuda söz ister:

1. Veri nerede durur?
2. Kurum kendi kayıtlarını denetleyebilir mi?
3. Veri ne zaman ve nasıl silinir?
4. Kesinti olursa ne olur?
5. Destek nasıl ve ne kadar hızlı verilir?

Bu belge her konuda sitede yazanı anlatır. Sonra kodda ve canlıda bulunanı anlatır. En sonda bir söz önerir.

## Karşılaştırma

### 1. Veri konumu

Site, platformun Almanya'daki (AB) veri merkezlerinde çalıştığını yazar.

Canlı giriş sunucusu Hetzner'deki tek bir sunucuda çalışır. E-postayı Resend servisi gönderir. Resend'in Avrupa bölgesi seçildi. Alan adının DNS kayıtlarını Cloudflare yönetir.

Öneri şudur. DevOps sorumlusu sunucunun konumunu doğrulayınca sitedeki söz kalır. Resend ve Cloudflare alt veri işleyen listesine girer.

DevOps sorumlusu konumu doğrular. Ürün sahibi sözü onaylar.

### 2. Denetim

Sitedeki denetim raporu teklifi örnek içeriktir.

Kodda kurum yöneticisi kendi kurumunun giriş raporunu alır. Bu kod `cloud/report.mjs` dosyasındadır. Olay dışa aktarımı `event-export.mjs` dosyasındadır. Ayar denetimi `config-audit.mjs` dosyasındadır.

Realm dosyasına göre canlı sunucu giriş olaylarını 7 gün saklar. Canlı sunucu yönetici olaylarını da kaydeder.

Öneri şudur. Kurum yöneticisine kendi giriş raporu sözü verilir. Dış denetim raporu sözü verilmez, çünkü böyle bir rapor yoktur.

Kararı ürün sahibi verir.

### 3. Silme

Sitedeki silme ve yedek süreleri örnek içeriktir.

Kodda kurum bir saklama süresi onaylar. Süre en çok 3650 gündür. Onaylı süre yoksa hiçbir kayıt silinmez. Bu kod `cloud/retention-policy.mjs` dosyasındadır.

Kodda kullanıcı kendi hesabının silinmesini ister. Talepte bir vazgeçme süresi vardır. Bu kod `deletion-requests.mjs` dosyasındadır.

Öneri şudur. Silme yolu sözü verilir. Süreleri ürün sahibi belirler. Yedekteki verinin silinme süresi IP-B62 yedek kuralına bağlanır.

Ürün sahibi süreleri belirler. DevOps sorumlusu yedek süresini uygular.

### 4. Kesinti

Sitedeki çalışma ve kurtarma hedefleri örnek içeriktir.

Canlıda tek kopyalı kurulum vardır. Ölçülmüş bir çalışma oranı yoktur.

Öneri şudur. Kesinti sözü IP-S01 kararına bağlanır. Kesinti olunca müşteriye e-postayla haber verilir. Haber verme yolu IP-B63 provasıyla denenir.

Ürün sahibi sözü onaylar. DevOps sorumlusu ölçer.

### 5. Destek

Sitedeki destek planları, saatler ve yanıt süreleri örnek içeriktir. Örneğin site kritik arızaya 30 dakikada yanıt yazar.

Kodda öncelikli destek hakkı olan kurum destek talebi açar. Bu kod `cloud/support.mjs` dosyasındadır.

Canlıda teknik sorular `atonota/idpass` deposunda konu olarak açılır. Güvenlik açığı gizli bildirim kanalıyla gelir.

Öneri şudur. Yanıt sürelerini ürün sahibi belirler. Onaya kadar sitede süre sözü verilmez.

Kararı ürün sahibi verir.

## Sertifika ve kapasite

- Sitedeki sertifikalar ve sızma testi örnek içeriktir. Bunların kanıtı yoktur.
- Sertifika sözü verilmemeli. Sitedeki örnek sertifika metni kaldırılmalı. Bu bir öneridir.
- Kodda ayrılmış sunucuya yönlendirme vardır. Kod `cloud/dedicated.mjs` dosyasındadır. Kapasite ölçümü yoktur. Ayrılmış sunucu sözü IP-S01 ölçümünden sonra verilir.

## Ürün sahibinin yanıtlayacağı sorular

1. Veri konumu sözü "Almanya" mı, "Avrupa Birliği" mi olsun?
2. Giriş olayları kaç gün saklansın? Bugün 7 gündür.
3. Hesap silme talebinde vazgeçme süresi kaç gün olsun?
4. Kurumsal destek için yanıt süreleri ne olsun?
5. Sitedeki örnek sertifika metni kaldırılsın mı?

## Onay kaydı

| Taahhüt | Karar | Onaylayan rol | Tarih | Ölçüm kaydı |
| --- | --- | --- | --- | --- |
| Veri konumu | | Ürün sahibi | | |
| Denetim | | Ürün sahibi | | |
| Silme | | Ürün sahibi | | |
| Kesinti | | Ürün sahibi | | IP-S01 |
| Destek | | Ürün sahibi | | |
