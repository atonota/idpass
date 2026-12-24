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
5. İki uygulama aynı kişi için farklı kullanıcı numaraları (`sub`) alır.

## Hangi bilgiler ayrılır

Örnek yalnız `openid` kapsamını kullanır. Varsayılan ve isteğe bağlı kapsamları boş bırakır.
Bu yüzden iki uygulama ortak e-posta, ad veya kullanıcı adı almaz.
Örnek kayıtlı istemci ayarını yeniden üretirken de bu kapsamları temizler.
Kimlik dışında ek alan eşlemesi varsa işlem durur.
Mevcut uygulamanın kapsamlarını değiştirmeden önce diğer özellikleri kontrol edin.

## Ortak oturumun sınırı

Giriş dönüş adresinde `session_state` alanı bulunmaz.
Ancak Keycloak tek oturumda iki uygulamaya aynı oturum numarasını verebilir.
Bu numara belirteçlerde `sid` olarak görünür.
Belirteç yanıtında `session_state` olarak da görünebilir.
Bu alanlarla iki uygulamadaki oturumlar ilişkilendirilebilir.
Bu örnek tam oturum ayrımı sağlamaz.
Kişiyi tanımak için yalnız sağlayıcı adresini ve `sub` değerini birlikte kullanın.

## Gizli değer

Tuz, kimliği üretmek için kullanılan gizli değerdir.
Kurulum hizmeti tuzu bir kez üretir ve saklar.
Tuzu değiştirmeyin. Tuz değişirse kişiler yeni kimlik alır.

## Örneği çalıştırma

Bu örnek Keycloak'a bağlanmaz. Örnek yalnız özeti ekrana yazar.

1. Her uygulama için deneme tuzu üretin: `node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"`
2. Tuzları ortam değişkeni olarak verin: `IDPASS_P236_ADA_SALT` ve `IDPASS_P236_BORA_SALT`.
3. Depo kökünde komutu çalıştırın: `node examples/pairwise-clients/clients.mjs`

Komut yalnız uygulama numarasını ve kimlik eşlemesini gösterir.
Tuzun yerine `[gizli]` yazılır. Özet istemci ayarı olarak kullanılamaz.
Yeni istemci, giriş kodunu koruyan PKCE denetiminde S256 yöntemini zorunlu tutar.
Örnek kayıtlı istemcinin PKCE ayarını korur.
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

İlk altı test Keycloak'a bağlanmaz.
Yedinci test yerel bir deneme Keycloak'ı ister.
Bu test için `IDPASS_P236_KEYCLOAK`, `IDPASS_P236_ADMIN_USER` ve `IDPASS_P236_ADMIN_PASSWORD` değerlerini verin.
Adres yalnız bu bilgisayarı göstermelidir. Adres verilmezse test atlanır.
Yedinci test yalnız geçici deneme ortamında parolayla giriş yapar.
