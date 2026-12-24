# İki uygulama için ayrı kimlik örneği

Bu örnek iki bağımsız uygulama için Keycloak istemci ayarı üretir.
Aynı kişi iki uygulamada iki farklı kimlik alır.
Kişi aynı uygulamaya yeniden girince aynı kimliği alır.

Örnek yeni bir kural yazmaz. Örnek `withPairwiseSubject` işlevini kullanır.
Bu işlev `@atonota/idpass/oidc/subjects` içindedir.

## Nasıl çalışır

1. Her uygulamanın kendi alan adı vardır. Örnekte `ada.example` ve `bora.example` kullanılır.
2. Keycloak sektörü dönüş adresinin alan adından çıkarır.
3. Her uygulamanın kendi gizli tuzu vardır.
4. Keycloak kişinin kimliğini sektör, kişi ve tuzla üretir.
5. Bu yüzden iki uygulama ortak bir kimlik görmez.

Tuz, kimliği üretmek için kullanılan gizli değerdir.
Kurulum hizmeti tuzu bir kez üretir ve saklar.
Tuzu değiştirmeyin. Tuz değişirse kişiler yeni kimlik alır.

## Örneği çalıştırma

Bu örnek Keycloak'a bağlanmaz. Örnek yalnız ayarı ekrana yazar.

1. Her uygulama için deneme tuzu üretin: `node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"`
2. Tuzları ortam değişkeni olarak verin: `IDPASS_P236_ADA_SALT` ve `IDPASS_P236_BORA_SALT`.
3. Depo kökünde komutu çalıştırın: `node examples/pairwise-clients/clients.mjs`

Komut iki istemci ayarını yazar. Tuzun yerine `[gizli]` yazılır.
Ayarı Keycloak'a gönderirken kendi sunucunuzda gerçek tuzu kullanın.
Bu ayarı tarayıcıya göndermeyin.

## Hata durumları

- İki uygulama aynı alan adını kullanırsa örnek durur.
- İki uygulama aynı tuzu kullanırsa örnek durur.
- Aynı uygulama kimliği iki kez yazılırsa örnek durur.
- Kayıtlı istemcinin tuzu değiştirilmek istenirse örnek durur.
- Bir tuz eksikse komut yalnız eksik değişkenin adını yazar.

## Test

Depo kökünde şu komutu çalıştırın: `node --test tests/id-p236-example.test.mjs`

İlk üç test Keycloak'a bağlanmaz.
Dördüncü test yerel bir deneme Keycloak'ı ister.
Bu test için `IDPASS_P236_KEYCLOAK`, `IDPASS_P236_ADMIN_USER` ve `IDPASS_P236_ADMIN_PASSWORD` değerlerini verin.
Adres yalnız bu bilgisayarı göstermelidir. Adres verilmezse test atlanır.
Dördüncü test girişi tarayıcıyla değil, parolayla yapar.
