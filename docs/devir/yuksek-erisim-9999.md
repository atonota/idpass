# Devir notu: giriş hizmetini %99,99 çalışma oranına taşıma

Bu not DevOps sorumlusu için yazıldı. Notu bir ajan 26 Aralık 2026 Cumartesi günü hazırladı. Ajan sunucuda hiçbir şeyi değiştirmedi.

## Amaç

Ürün sahibi 26 Aralık 2026 Cumartesi günü yeni bir hedef koydu. Giriş hizmetinin aylık çalışma oranı %99,99 olacak.

- %99,99 ayda en çok yaklaşık 4,4 dakika kesinti demektir.
- Bugünkü söz en az %99,5'tir. Bu söz ayda yaklaşık 3,6 saat kesintiye izin verir.
- Bugün giriş hizmeti tek sunucuda çalışıyor. Bu kurulum %99,99'u tutamaz.
- Bir insan 4 dakikada arızayı görüp düzeltemez. Bu yüzden arızayı sistem kendisi atlatmalıdır.

Site bugün iki değeri ayrı yazar. Söz %99,5'tir. Hedef %99,99'dur. Hedef ancak 6. bölümdeki ölçüm tutunca söz olur.

## Bugünkü kurulum

- Canlı giriş hizmeti `idpass-pass` adlı compose projesidir. Kurulum dosyaları metaops deposunun `sunucu/idpass-pass/` klasöründedir.
- Bir Keycloak kopyası ve bir PostgreSQL 17 veritabanı aynı sunucuda çalışır.
- Canlı imaj 0.1.0 sürümü değildir. Ayrıntı [IP-F06 kararındadır](../kararlar/ip-f06-canliya-hazirlik-karari.md).
- Yönetim ekranı yalnız Tailscale üzerinden açılır. Bu kural yeni kurulumda da korunur.

## Depoda hazır olan denemeler

Bu denemeler yerel Docker'da geçti. Yeni kurulum aynı yolları kullanır:

- `npm run trial:cluster` komutu iki Keycloak sunucusunu tek küme yapar.
- `npm run trial:failover` komutu bir sunucuyu durdurur. Oturum öteki sunucuda sürer.
- `npm run trial:upgrade` komutu sunucuları tek tek yükseltir. Yeni girişler kesilmez.
- `npm run trial:restore` komutu yedeği ayrı bir sunucuda geri yükler.

Adımlar deponun `README.md` dosyasındadır.

## 1. Sunucular

Sunucuları ürün sahibi satın alır. Önerilen düzen üç sunucudur:

| Sunucu | Yer | En az donanım | Görevi |
| --- | --- | --- | --- |
| A | Hetzner Falkenstein (`fsn1`) | 4 ayrılmış çekirdek, 16 GB bellek, 160 GB disk | Keycloak, PostgreSQL, etcd |
| B | Hetzner Nürnberg (`nbg1`) | A ile aynı | Keycloak, PostgreSQL, etcd |
| C | Hetzner Helsinki (`hel1`) | 2 çekirdek, 4 GB bellek | Yalnız etcd |

- A ile B ayrı veri merkezlerindedir. Biri düşerse öteki giriş hizmetini sürdürür.
- C oy verir. Üç etcd üyesinden ikisi ayakta kalırsa veritabanı kendi başına yeni ana kopya seçer.
- C kişisel veri tutmaz. Kişisel veri yalnız Almanya'daki A ve B sunucularında durur. Sitedeki "veriler Almanya'da" sözü bu yüzden doğru kalır.
- Üç sunucu aynı Hetzner özel ağına bağlanır. Ağın bölgesi `eu-central` olur.
- Yük denemesinde Keycloak 1,4 GB bellek kullandı. 16 GB bellek veritabanına da yer bırakır.
- Hetzner'in sunucu adları değişebilir. Donanımı tablodaki değerlere göre seçin. Örneğin bugünkü CCX ailesi A ve B için uygundur.

## 2. Veritabanı

Önerimiz PostgreSQL 17, Patroni ve etcd üçlüsüdür. Patroni ana kopyayı seçer. etcd seçimin oylarını tutar.

1. A ve B sunucusuna PostgreSQL 17 ve Patroni kurun.
2. Üç sunucuya etcd kurun. Üç üye özel ağdan konuşsun.
3. Patroni ayarında `synchronous_mode: true` ve `synchronous_mode_strict: false` değerlerini kullanın.
   - Birinci değer, onaylanan her kaydın iki veri merkezinde de durmasını sağlar.
   - İkinci değer, tek sunucu kalınca yazmanın durmamasını sağlar.
4. Veritabanı portunu yalnız özel ağa açın. İnternete açmayın.
5. Sürekli WAL arşivini yedek sunucusuna gönderin. Örneğin pgBackRest kullanılabilir. WAL, veritabanının değişiklik kaydıdır. Bu arşiv veri kaybını 24 saatten birkaç dakikaya indirir.
6. Günlük yedek IP-B62 notundaki gibi sürer. Yedek aynı veri merkezinde durmamalı.

## 3. Keycloak

İki Keycloak sunucusu tek küme olur. Bu ayar adları Keycloak 26.8.2'de doğrulandı:

```text
KC_DB=postgres
KC_DB_URL=jdbc:postgresql://<A-özel-adres>:5432,<B-özel-adres>:5432/keycloak?targetServerType=primary
KC_CACHE=ispn
KC_CACHE_STACK=jdbc-ping
KC_CACHE_EMBEDDED_NETWORK_BIND_ADDRESS=<bu sunucunun özel adresi>
KC_HOSTNAME=https://pass.idpass.dev
KC_HEALTH_ENABLED=true
```

- `targetServerType=primary` ayarı, Keycloak'ı her zaman ana veritabanı kopyasına bağlar. Patroni ana kopyayı değiştirince Keycloak yeni kopyayı kendisi bulur.
- `jdbc-ping` ayarında küme üyeleri birbirini veritabanından bulur. Küme portu 7800'dür. Bu portu yalnız özel ağa açın.
- Keycloak 26 oturumları veritabanında da saklar. Bu yüzden iki sunucu birden yeniden açılsa bile kullanıcıların oturumu kapanmaz.
- Canlı kurulumdaki öteki ayarları koruyun. Örneğin tema, e-posta bildirimi ve oturum sıfırlama dinleyicisi aynı kalır. Ayarlar metaops deposundaki `sunucu/idpass-pass/compose.yaml` dosyasındadır.
- Yeni kurulumda doğrudan 0.1.0 sürümünü kullanın. `IDPASS_ADMIN_NETWORKS` ayarını Tailscale ağına göre yazın. Bu adım IP-F06 kararındaki 1. konuyu da kapatır.
- Yönetim ekranını her iki sunucuda da yalnız Tailscale üzerinden açın.

## 4. Trafiği iki sunucuya dağıtma

`pass.idpass.dev` adının DNS kaydı Cloudflare'dedir. Önerimiz Cloudflare'in yük dengeleme eklentisidir. Bu eklenti ücretlidir. Eklentiyi ürün sahibi satın alır.

1. A ve B sunucusunu aynı havuza koyun.
2. Sağlık denetimi Keycloak'ın hazır olma ucunu sorsun. Bu uç `/health/ready` adresidir.
3. Hazır olma ucu bugün internete kapalıdır. Caddy'de yalnız sağlık denetimine açılan ayrı bir yol açın. Yol gizli bir başlık istesin. Başlığın değeri Cloudflare'in sağlık ayarında dursun. Değeri Git'e yazmayın.
4. Yük dengelemeyi yalnız DNS modunda kurun. Bu modda trafik Cloudflare'den geçmez. Parolalar ve oturumlar Cloudflare'e uğramaz.
5. DNS kaydının ömrünü 30 saniye yapın.

Bu düzende bir sunucu düşünce geçiş yaklaşık 2 dakika sürer. Bu süre aylık 4,4 dakikalık payın yarısıdır. Bu yüzden ayda en çok bir sunucu düşmesi kaldırılabilir.

Cloudflare'in trafiği kendisinden geçirmesi daha hızlı geçiş sağlar. Ama bu değişiklik giriş trafiğini Cloudflare'den geçirir. Bu durumda alt veri işleyen listesi ve veri işleme sözleşmesi de değişmelidir. Bu kararı ürün sahibi verir.

## 5. Uyarı ve durum sayfası

1. Çalışma oranını Hetzner dışından ölçen bir izleme kurun. Ölçüm her dakika giriş sayfasını ve OIDC keşif adresini sorsun.
2. Ölçümün sonucunu herkese açık bir durum sayfasında gösterin. Örneğin `status.idpass.dev` adresi kullanılabilir.
3. Arıza uyarısı gece de görülen bir kanala gitsin. Örneğin telefon bildirimi kullanılabilir. Bu adım IP-F06 kararındaki 6. konuyu kapatır.
4. Uyarı kuralları IP-B37 notundaki gibi kalır. Yalnız hedef kanal değişir.

## 6. Ölçüm ve söz

- Ölçüm takvim ayı boyunca yapılır. Ayın bütün dakikaları sayılır. Planlı bakım da kesinti sayılır.
- Ölçümün kaynağı 5. bölümdeki dış izlemedir.
- Yeni kurulum 3 takvim ayı boyunca her ay en az %99,99 tutarsa hedef söz olur.
- Söz olunca IP-S01 kararı ve sitedeki güven merkezi güncellenir.
- Bir ay %99,99'un altında kalırsa sayım baştan başlar.

## 7. Geçiş sırası

1. Üç sunucuyu kurun ve özel ağa bağlayın.
2. etcd, PostgreSQL ve Patroni'yi kurun. Ana kopya seçimini deneyin. Örneğin A'yı kapatın ve B'nin ana kopya olduğunu görün.
3. Keycloak 0.1.0 sürümünü iki sunucuya kurun. İki üyenin aynı kümede olduğunu kayıtlardan doğrulayın.
4. Deneme verisiyle `trial:failover` adımlarını gerçek sunucularda tekrarlayın.
5. Canlı veritabanının dökümünü alın. Dökümü yeni kümeye yükleyin. Bu adım kısa bir planlı kesinti ister. Kesintiyi 7 gün önceden duyurun.
6. Cloudflare havuzunu açın. `pass.idpass.dev` adını havuza çevirin.
7. Eski kurulumu en az 14 gün kapalı tutun ama silmeyin. Geri dönüş bu kurulumla yapılır.

## Kabul ölçütü

Bütün maddeler gerçek sunucularda denenmelidir:

1. A sunucusu kapatılınca giriş 2 dakika içinde B sunucusundan sürer.
2. A sunucusu kapatılınca açık oturumlar kapanmaz.
3. Ana veritabanı kopyası kapatılınca Patroni 1 dakika içinde yeni ana kopya seçer.
4. Onaylanan son kayıt yeni ana kopyada da vardır.
5. Keycloak sunucuları tek tek yükseltilince yeni girişler kesilmez.
6. Yedek, yedek sunucusundan ayrı bir deneme sunucusuna geri yüklenir ve giriş çalışır.
7. Dış izleme, kesintiyi 1 dakika içinde gece kanalına bildirir.
8. Yönetim ekranı internetten açılmaz. Yalnız Tailscale üzerinden açılır.

Her denemenin sonucunu bu notun sonuna tarihiyle yazın.

## Geri dönüş

- Eski `idpass-pass` kurulumu 14 gün durur.
- Geri dönüş için `pass.idpass.dev` kaydı eski sunucunun adresine çevrilir.
- Yeni kümede açılan hesaplar eski kurulumda yoktur. Bu yüzden geri dönüşten önce yeni kümenin dökümü eski kuruluma yüklenir.

## Ürün sahibinin işleri

1. A, B ve C sunucularını satın alır.
2. Cloudflare yük dengeleme eklentisini satın alır.
3. Resend planını yükseltir. Ücretsiz plan günde 100 e-posta gönderir.
4. Dış izleme ve durum sayfası ücretliyse planını satın alır.

## Sonuçlar

Bu bölümü DevOps sorumlusu doldurur.

| Tarih | Madde | Sonuç | Not |
| --- | --- | --- | --- |
| | | | |
