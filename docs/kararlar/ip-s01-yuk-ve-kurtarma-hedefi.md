# IP-S01 karar taslağı: yük ve kurtarma hedefi

Bu belge IP-S01 görevinin karar taslağıdır. Belgeyi bir ajan hazırladı.

Bu belge bir taslaktır. Ürün sahibi onaylamadan hiçbir değer müşteriye söylenmez.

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
- Canlı sunucuda yük ölçümü yapılmadı. Kurtarma süresi de ölçülmedi.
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

| Tarih | Ortam | Sürüm | Konu | Ölçülen değer | Ölçen |
| --- | --- | --- | --- | --- | --- |
| | | | | | |

## Onay kaydı

| Karar | Onaylayan rol | Tarih | Not |
| --- | --- | --- | --- |
| Değerler kabul edildi | Ürün sahibi | | |
