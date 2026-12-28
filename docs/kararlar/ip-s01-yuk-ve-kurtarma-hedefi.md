# IP-S01 kararı: yük ve kurtarma hedefi

Bu belge IP-S01 görevinin kararıdır. Belgeyi bir ajan hazırladı. Değerler deneme ortamında ölçüldü.

Ürün sahibi 25 Aralık 2026 Cuma günü kararı ajana bıraktı (D-10). Ajan değerleri deneme ortamında ölçtü. Onaylanan değerler aşağıdaki "Onaylanan değerler" bölümündedir.

## Bu belge neyi çözer?

Müşteriye sunulan kapasitenin ölçülebilir bir tanımı yoktur. Bu belge beş değer önerir:

1. Aynı anda kaç giriş yapılabilir?
2. Hata oranı en çok ne olur?
3. Giriş ne kadar sürede yanıt verir?
4. Arızada en çok ne kadar veri kaybolur?
5. Arızadan sonra servis ne kadar sürede geri gelir?

Her değer bir birim, bir ölçüm aralığı ve bir sorumlu taşır.

## Bugünkü durum

- Canlı giriş sunucusu tek bir Keycloak kopyasıdır. Veritabanı aynı makinededir.
- Canlı sunucuda yük ölçümü yapılmadı. Ölçümler 25 Aralık 2026 Cuma günü deneme ortamında yapıldı. Deneme ortamı canlıyla aynı imajı kullanır.
- Ölçüm için gereken kod depoda vardır:
  - `timings.mjs` dosyasındaki `LoginLoadTrial` sınıfı giriş süresini ölçer.
  - `restore.mjs` dosyasındaki `RestoreTrial` sınıfı geri yükleme süresini milisaniye olarak verir.
  - `failover.mjs` dosyasındaki `SessionFailoverTrial` sınıfı bir kopya kapanınca kaybolan süreyi ölçer.
- Bu ölçümler canlı sunucuda yapılmaz. Ölçüm yalıtılmış deneme ortamında yapılır. Bu ortamı IP-B58 görevi kurar.

## Önerilen değerler

Tablodaki bütün değerler öneridir. Değerler ilk müşteri için seçildi. Tek kopyalı kuruluma uygun tutuldu.

| Konu | Öneri | Birim | Ölçüm aralığı | Ölçen | Onay |
| --- | --- | --- | --- | --- | --- |
| Eşzamanlı giriş | öneri: 50 | Aynı anda süren giriş | 10 dakikalık yük denemesi | DevOps sorumlusu | Bekliyor |
| Saniyedeki giriş | öneri: 10 | Saniyedeki başarılı giriş | Aynı yük denemesi | DevOps sorumlusu | Bekliyor |
| Hata oranı | öneri: en çok %1 | Başarısız isteklerin bütün isteklere oranı | Yük denemesi ve canlıda 30 günlük pencere | DevOps sorumlusu | Bekliyor |
| Giriş sayfası yanıt süresi | öneri: en çok 800 | Milisaniye, isteklerin %95'i | Yük denemesi | DevOps sorumlusu | Bekliyor |
| Belirteç ucu yanıt süresi | öneri: en çok 500 | Milisaniye, isteklerin %95'i | Yük denemesi | DevOps sorumlusu | Bekliyor |
| Aylık çalışma oranı | öneri: en az %99,5 | Ayın dakikaları | Takvim ayı | DevOps sorumlusu | Bekliyor |
| Veri kaybı sınırı | öneri: en çok 24 | Saat | Her geri yükleme denemesi | DevOps sorumlusu | Bekliyor |
| Kurtarma süresi | öneri: en çok 4 | Saat | Her geri yükleme denemesi | DevOps sorumlusu | Bekliyor |

Terimlerin anlamı şöyledir:

- Hata oranı sunucu hatalarını ve zaman aşımlarını sayar. Yanlış parola hata sayılmaz.
- Belirteç ucu, uygulamanın giriş kodunu belirtece çevirdiği adrestir.
- Veri kaybı sınırı, son yedekten arızaya kadar geçen en uzun süredir. Örneğin günlük yedek 24 saati karşılar.
- Kurtarma süresi, arızanın fark edilmesinden girişin yeniden çalışmasına kadar geçen süredir.

## Onaylanan değerler

Değerler ölçümden sonra seçildi. Belirteç ucunun hedefi iki hız için ayrı yazıldı. Tam hızda 500 ms tutmadı.

| Konu | Karar | Birim | Ölçülen | Dayanak |
| --- | --- | --- | --- | --- |
| Eşzamanlı giriş | en az 50 | Aynı anda süren giriş | 50, hata yok | Tepe yük |
| Saniyedeki giriş | en az 10 | Saniyedeki başarılı giriş | 9,92 sürekli, 124 tepe | Sürekli ve tepe yük |
| Hata oranı | en çok %1 | Sunucu hatası ve zaman aşımı | %0 | İki deneme |
| Giriş sayfası yanıt süresi | en çok 800 ms | İsteklerin %95'i | 6 ms sürekli, 74 ms tepe | İki deneme |
| Belirteç ucu, saniyede 10 girişte | en çok 500 ms | İsteklerin %95'i | 67 ms | Sürekli yük |
| Belirteç ucu, 50 eşzamanlı girişte | en çok 1.000 ms | İsteklerin %95'i | 854 ms | Tepe yük |
| Aylık çalışma oranı | en az %99,5 | Ayın dakikaları | Ölçülmedi | Canlıda takvim ayı boyunca izlenir. |
| Veri kaybı sınırı | en çok 24 saat | Son yedekten arızaya | Ölçülmedi | Proje sahibine göre günlük yedek Press tarafında kurulu. Ajan bu yedeği görmedi. |
| Kurtarma süresi | en çok 4 saat | Arızadan girişin dönmesine | Veritabanı 3,1 sn, açılış 5,7 sn | Kurtarma denemesi. Yedeği bulma ve sunucuya taşıma süresi ölçülmedi. |

## Neden bu değerler?

- %99,5 çalışma oranı ayda yaklaşık 3,6 saat kesintiye izin verir. Tek kopyalı kurulum bakım için kapanır. Bu yüzden daha yüksek bir oran önerilmedi.
- 24 saatlik veri kaybı sınırı günlük yedekle karşılanır. Daha kısa sınır sürekli veritabanı kaydı ister. Bu ek kurulum IP-B62 görevine eklenir.
- Yük değerleri ilk müşteri içindir. Daha büyük müşteri yeni ölçüm ister.

## Ölçüm nasıl yapılır?

DevOps sorumlusu bu adımları yalıtılmış deneme ortamında yapar:

1. Deneme ortamını canlıyla aynı sürümle kurun. Kurulum IP-B58 devir notundadır.
2. Yük denemesini 10 dakika çalıştırın. Sonuçta yanıt sürelerini ve hata oranını yazın.
3. Son yedeği deneme ortamına geri yükleyin. Geri yükleme süresini yazın.
4. Yedeğin alındığı anı ve geri yüklenen son kaydı karşılaştırın. Aradaki süre veri kaybıdır.
5. Sonuçları bu belgenin "Ölçüm kaydı" bölümüne yazın.

Ölçülen değer öneriyi karşılamazsa iki yol vardır. Ürün sahibi değeri gevşetir ya da DevOps sorumlusu kurulumu güçlendirir.

## Bu karar onaylanınca ne olur?

- Site yalnız onaylı ve ölçülmüş değerleri gösterir.
- Güven sayfasındaki örnek çalışma ve kurtarma hedefleri onaylı değerlerle değişir.
- Hedefi tanımsız kapasite satılmaz. Örneğin onaysız bir ayrılmış sunucu sözü verilmez.

## Ölçüm kaydı

Ölçümler 25 Aralık 2026 Cuma günü yapıldı. Ortam b3d'deki deneme ortamıdır (metaops `sunucu/idpass-deneme`). Sürüm `idpass-pass:10eef6d-eposta-dil` imajıdır. Ölçüm betiği `sunucu/idpass-deneme/yuk-olcumu.mjs` dosyasıdır. Betik 50 ayrı deneme hesabı kullanır. İstekler sunucunun kendi adresinden gönderildi. Bu yüzden ağ gecikmesi ölçüme girmedi.

| Deneme | Süre | Eşzamanlı giriş | Saniyedeki giriş | Hata oranı | Giriş sayfası, %95 | Belirteç ucu, %95 |
| --- | --- | --- | --- | --- | --- | --- |
| Hedef hızda sürekli yük | 10 dakika | en çok 2 | 9,92 | %0 (12.000 istek) | 6 ms | 67 ms |
| Tam hızda tepe yük | 2 dakika | 50 | 124,45 | %0 (29.924 istek) | 74 ms | 854 ms |
| Tam hızda kısa yük, 10 kişi | 1 dakika | 10 | 140,49 | %0 | 11 ms | 78 ms |
| Tam hızda kısa yük, 20 kişi | 1 dakika | 20 | 199,09 | %0 | 16 ms | 117 ms |

| Kurtarma denemesi | Ölçülen değer |
| --- | --- |
| Deneme veritabanının yedeğini alma (8,2 MB) | 1,4 saniye |
| Boş bir PostgreSQL 17 veritabanı hazırlama | 4,9 saniye |
| Yedeği boş veritabanına geri yükleme | 3,1 saniye |
| Geri yüklenen hesap sayısı | 52 hesabın 52'si |
| Keycloak'ın açılışı | 5,7 saniye |

Ölçümde iki ders çıktı:

1. Tek bir hesap saniyede en çok 15 kez girebildi. Aynı hesabın girişleri sıraya girer. Bu, gerçek kullanımı kısıtlamaz. Ama ölçüm çok hesapla yapılmalıdır.
2. İlk ölçüm betiğinde giriş sayfası isteği yanlış biçimdeydi. Keycloak bu istekleri reddetti. Giriş hatası uyarısı (IP-B37) bunu doğru yakaladı. Betik düzeltildi ve ölçüm yeniden yapıldı. Tablodaki değerler düzeltilmiş ölçümdür.

## Yeni çalışma oranı hedefi

Ürün sahibi 26 Aralık 2026 Cumartesi günü yeni bir hedef koydu. Aylık çalışma oranının hedefi %99,99 olur.

- Bugünkü söz değişmez. Söz en az %99,5'tir.
- %99,99 bugün yalnız hedeftir. Tek sunucu bu hedefi tutamaz.
- Hedef için giriş hizmeti iki ayrı veri merkezine taşınır. Adımlar [devir notundadır](../devir/yuksek-erisim-9999.md).
- Yeni kurulum 3 takvim ayı boyunca her ay en az %99,99 tutarsa hedef söz olur.
- Söz olunca bu belge ve sitedeki güven merkezi yeniden güncellenir.

## Onay kaydı

| Karar | Onaylayan rol | Tarih | Not |
| --- | --- | --- | --- |
| Değerler kabul edildi | Ürün sahibi kararı ajana bıraktı, ajan ölçümle seçti (D-10) | 25 Aralık 2026 Cuma | Çalışma oranı ve veri kaybı canlıda izlenir. |
| %99,99 hedefi eklendi, söz %99,5 kaldı | Ürün sahibi | 26 Aralık 2026 Cumartesi | Hedef 3 aylık ölçümden sonra söz olur. |
