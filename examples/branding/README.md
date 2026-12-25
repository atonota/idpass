# idpass marka örneği

Bu örnek giriş ekranında marka hakkını gösterir.
Aynı sekmede iki deneme uygulaması sırayla açılır.
Ücretli uygulamada "Secured by idpass" yazısı görünmez.
Ücretsiz uygulamada bu yazı her zaman görünür.

## Kurulum

Komutları bu klasörde sırayla çalıştırın.

1. Paketi oluşturun: `npm pack ../..`
2. Paketi kurun: `npm install ./atonota-idpass-0.1.0.tgz keycloak-js@26`
3. Sunucuyu başlatın: `npm start`
4. Tarayıcıda `http://127.0.0.1:5175/` adresini açın.

Sunucu her açılışta yeni bir deneme anahtarı üretir.
Anahtar yalnız bellekte durur.
Gerçek hesap, ödeme ve müşteri verisi kullanılmaz.

## Akış

1. Kullanıcı "Vitrin (ücretli deneme)" düğmesine basar.
2. Sayfa önceki giriş bloğunu hemen kaldırır.
3. Sunucu imzalı plan yanıtını gönderir.
4. Sayfa imzayı `PlanVerifier` ile denetler.
5. Sayfa giriş bloğunu `mountBrandedLogin` ile kurar.
6. Kullanıcı "Günlük (ücretsiz deneme)" düğmesine basar.
7. Sayfa ücretsiz uygulamayı "Secured by idpass" yazısıyla gösterir.

## Geç gelen yanıt

Kullanıcı başka bir uygulama seçerse eski yanıt geçersiz olur.
Eski yanıt sonradan gelse bile sayfa bu yanıtı atar.
Böylece ücretli marka ücretsiz uygulamada kalmaz.

İmza başka bir uygulamaya aitse sayfa planı ücretsiz sayar.
Bu durumda "Secured by idpass" yazısı görünür.

## Logo

Logoyu sunucu temizler ve Keycloak teması gösterir.
Bu sayfa tarayıcıda logo istemez.
`cloud/badge.mjs` dosyası `cloud/logo.mjs` dosyasını yükler.
`cloud/logo.mjs` Node kitaplıklarına bağlıdır.
Bu yüzden içe aktarma haritası `node:zlib` adını `zlib-browser.mjs` dosyasına bağlar.
Bu dosya logo temizlemez. İstenirse hata verir.
