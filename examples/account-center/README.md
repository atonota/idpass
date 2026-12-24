# Hesap merkezi örneği

Bu örnek bağımsız hesap merkezini çalıştırır. Hesap sahibi kendi güvenlik ekranına girer.

Hesap merkezi Keycloak'a kendi istemcisiyle bağlanır. İstemcinin adı `idpass-account` olur. İstemci, Keycloak'ta bir uygulamayı tanıtan kayıttır.

Örnek yeni bir kural yazmaz. Örnek `@atonota/idpass/account/entry` içindeki `AccountCenter` kodunu bağlar.

## Akış

1. Hesap sahibi tarayıcıda hesap merkezini açar.
2. Sunucu tarayıcıya bir oturum çerezi verir.
3. Sunucu tarayıcıyı Keycloak giriş ekranına gönderir.
4. Hesap sahibi Keycloak'ta giriş yapar.
5. Keycloak tarayıcıyı `/callback` adresine geri gönderir.
6. Sunucu Keycloak'ın yanıtını doğrular.
7. Sunucu tarayıcıyı `/security` adresine gönderir.
8. Güvenlik ekranı açılır.

## Neler reddedilir

Sunucu şu istekleri 403 durumuyla reddeder:

- başka bir istemci için verilmiş dönüş kodu,
- başka bir uygulamanın erişim belirteci,
- başka bir uygulamanın oturumu.

Erişim belirteci, Keycloak'ın girişten sonra verdiği kısa ömürlü anahtardır.

## Kayıtlar

Sunucu her istek için bir satır yazar. Örnek satır: `GET /security 200`.

Satırda yalnız yöntem, yol ve durum vardır. Sunucu kodu, belirteci, çerezi ve adres sorgusunu kayda yazmaz. Bilinmeyen yol `(başka yol)` olarak yazılır.

## Keycloak hazırlığı

Bu adımları yalnız bir Keycloak deneme alanında yapın. Gerçek kullanıcı kullanmayın.

1. Deneme alanına `idpass-account` istemcisini ekleyin.
2. İstemci ayarını `accountClientConfig` kodu üretir. Bu kod `@atonota/idpass/account/entry` paketindedir.
3. İstemcinin dönüş adresi `http://localhost:5175/callback` olmalıdır.

Hesap merkezini başka adreste açarsanız dönüş adresini de değiştirin. Dönüş adresi her zaman `<hesap merkezi adresi>/callback` olur.

## Yerel deneme

1. Depo kökünde terminali açın.
2. Keycloak alan adresini `IDPASS_ISSUER` değişkenine yazın. Örnek biçim: `http://localhost:8080/realms/<alan>`.
3. Hesap merkezi adresi başkaysa `IDPASS_ACCOUNT_ORIGIN` değişkenine yazın. Varsayılan adres `http://localhost:5175` olur.
4. İstemci adı başkaysa `IDPASS_ACCOUNT_CLIENT` değişkenine yazın. Varsayılan ad `idpass-account` olur.
5. `node examples/account-center/server.mjs` komutunu çalıştırın.
6. Terminalde görünen adresi temiz bir tarayıcıda açın.
7. Keycloak'ta deneme hesabıyla giriş yapın.
8. Güvenlik ekranı açılmalıdır.

Sunucu yalnız `127.0.0.1` adresini dinler. Kapı, hesap merkezi adresindeki kapıdır.

Gerçek ortamda adres `https` ile başlamalıdır. Bu durumda çerez `Secure` olarak verilir.

## Testler

Testler `tests/id-p268-account-center.test.mjs` dosyasındadır. Testte Keycloak benzetimle çalışır. Bu yüzden test sonucu canlı kabul sayılmaz.

Depo kökünde şu komutu çalıştırın: `node --test tests/id-p268-account-center.test.mjs`
