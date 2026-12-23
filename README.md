# idpass

Keycloak tabanlı bağımsız giriş, kayıt ve hesap kurtarma paketi. Sunumdan bağımsız kullanıcı arayüzü (Headless UI) parola veya oturum anahtarını ekran durumuna taşımaz.

## Frappe bağlantısı

Frappe 16 kullanan uygulamada `@atonota/idpass/frappe` yolundan `fromFrappe` işlevini alın.
`fromFrappe(adapter, frappe.boot, {returnTo})` ile istemciyi oluşturun.
Bağlantı yalnız `frappe.boot.lang` değerini okur. Dönüş adresini uygulama yapılandırmasından alın.
Dil desteklenmiyorsa istemci Türkçe kullanır. Sunucu oturumu ayrıca doğrular.
Frappe kullanmayan uygulamalar doğrudan `Idpass` sınıfıyla çalışabilir.

## Kullanım

Uygulamanızda keycloak-js 26 ile her istemci için ayrı bir Keycloak nesnesi oluşturun. Dönüş adresini uygulama ayarından okuyun. Kullanıcı girdisinden almayın.

```js
import Keycloak from 'keycloak-js'
import { Idpass } from './headless.mjs'
const adapter = new Keycloak({url:'http://localhost:8080', realm:'idpass-local', clientId:'idpass-local'})
const auth = new Idpass(adapter, {returnTo:'http://localhost:5173/'})
const unsubscribe = auth.subscribe(state => console.log(state.status))
await auth.start()
// auth.login(), auth.register(), auth.resetPassword(), auth.refresh(), auth.logout()
// Korunan her işlemden önce: await auth.authorize()
// unsubscribe(), auth.close()
```

Giriş ve kayıt için sağlayıcıya yönlendirin. Arayüz durumu tek başına sunucu yetkisi vermez.

## E-posta doğrulaması

Keycloak kayıtta e-posta doğrulamasını zorunlu tutar. Bağlantı yalnız kayıt adresine gider.
Bağlantı 15 dakika geçerlidir. Süresi biten bağlantı hesabı doğrulamaz.
Jetonda `email_verified` değeri doğru değilse istemci erişimi açmaz. Bu durumda durum `unverified` olur.
`unverified` durumunda kullanıcıyı yeniden `auth.login()` ile Keycloak sayfasına gönderin.
Başlatma başarısız olursa yeni bir sağlayıcı ve istemci oluşturun.

## Kayıt

Kayıt ekranı e-posta, ad ve soyad ister. Bu alanları `keycloak.json` içindeki kullanıcı profili zorunlu tutar.
Keycloak her e-posta adresine tek hesap açar. Yeni hesap doğrulanmamış başlar.
Kullanıcı parolasını Keycloak ekranında belirler.
Aynı adresle yeni kayıt gelirse Keycloak hesap açmaz.

Oturum 5 dakika boş kalırsa Keycloak oturumu kapatır. Korunan işlemden önce `auth.authorize()` çağırın. Bu çağrı oturumu sunucuda yeniler ve boş kalma süresini sıfırlar. Süre dolduysa çağrı "Yeniden giriş gerekli" hatası verir. O zaman `auth.login()` çağırın. İstemci yeni girişte kullanıcıdan yeniden doğrulama ister. Toplam oturum süresi Keycloak varsayılanında kalır.

## Hatalı giriş sınırı

Keycloak hatalı girişleri her hesap için ayrı sayar. Eşikler `keycloak.json` dosyasındadır.

- 5 hatalı girişten sonra hesap 5 dakika giriş yapamaz.
- Hatalar sürerse bekleme süresi uzar. Bekleme en çok 15 dakika olur.
- Hata sayacı 12 saat sonra sıfırlanır.
- Bekleme sırasında doğru parola da oturum açmaz.
- Ekran bu sırada her zaman "E-posta ya da parola yanlış." der.
- Bekleme bitince doğru parolayla giriş yapılır.
- Kısıtlama yalnız o hesabı etkiler. Öteki hesaplar giriş yapar.
- Hesap kalıcı olarak kapanmaz.

## Parola sıfırlama

“Parolamı unuttum” eylemi için `auth.resetPassword()` çağırın veya Keycloak giriş ekranındaki bağlantıyı kullanın.
İstemci e-posta ya da parola almaz; kullanıcıyı Keycloak `forgot-credentials` akışına (`login-reset-password.ftl`) yönlendirir.
Keycloak kayıtlı ve kayıtsız adres başvurularına aynı yansız yanıtı gösterir.
Süreli sıfırlama bağlantısı (15 dakika) yalnız kayıtlı adrese gönderilir. E-posta ile parola gönderilmez.
Bağlantı tek kullanımlıktır. Kullanıcı yeni parolayı kaydedince Keycloak bağlantıyı geçersiz kılar.
Aynı bağlantı yeniden açılırsa Keycloak `expiredActionMessage` iletisini gösterir. Eski parola da artık çalışmaz.
E-posta bağlantının yalnız bir kez kullanılabileceğini söyler (`atResetOnce`).

## Yerel deneme

- Node.js 24 ile `npm test` çalıştırın. Testler bellekteki örnek sağlayıcıyı kullanır.
- Colima üzerinde `docker build -t idpass-local .` komutunu çalıştırın.
- `docker network create idpass-local` ile ayrı bir ağ açın.
- Önce posta kutusunu başlatın.
  `docker run --rm --network idpass-local --name idpass-mail -p 127.0.0.1:8025:8025 axllent/mailpit`
- Ayrı bir terminalde kimlik sunucusunu başlatın.
  `docker run --rm --network idpass-local -p 127.0.0.1:8080:8080 idpass-local`
- Gelen postayı `http://localhost:8025` adresinde açın.
- Adresler yalnız yerel deneme içindir. Üretimde kullanılmaz.

Türkçe ve İngilizce giriş ve e-posta temaları aynı kuruluşun corecore deposundaki identity/keycloak/themes/identity dizininden alındı. Temel stil derleme sırasında ilgili Keycloak sürümünden üretilir. Kimlik sunucusu ve onun bileşenleri kendi lisanslarını korur.

[Beş aşamadaki bağımsız işler](https://karacaismail.github.io/frappesetup/idpass/)

Giriş ve kayıtta dil seçmek için kurucu seçeneklerine `locale: 'tr-TR'` veya `locale: 'en-GB'` ekleyin. Desteklenmeyen bir değer Türkçeye döner. Dil belirtilmezse seçimi Keycloak yapar.

## Giriş yanıtının doğrulanması

İstemci keycloak-js kitaplığının çözdüğü belirteçleri denetler. Belirteç bu kimlik alanından ve bu istemci için verilmiş olmalıdır. Süresi de geçmemiş olmalıdır. Başka uygulama için verilen yanıt oturum açmaz. Bu durumda istemci belirteçleri siler ve durumu `rejected` yapar.
Görünüm yalnız `status` ve `authenticated` değerlerini alır. Kişiyi eşleştirmek için `auth.identity` değerini okuyun. Bu değer yalnız sağlayıcı adresini (`issuer`) ve kalıcı kullanıcı numarasını (`subject`) taşır. Uygulama yetkisini sunucuda ayrıca denetleyin.

Çıkış yalnız bu cihazın oturumunu kapatır. `auth.logout()` önce yerel oturumu geçersiz kılar. Sonra Keycloak çıkışını kayıtlı dönüş adresiyle tamamlar. Korunan sayfayı `new ProtectedPage(auth, yukle)` ile açın. Oturum kapanınca sayfa içeriği silinir. Eski oturumla gelen geç yanıt gösterilmez.

## Yönetici için ikinci doğrulama

Keycloak yöneticiden parola ve doğrulama uygulaması kodu ister. Yönetici, `idpass-admin` rolü olan kullanıcıdır.
`keycloak.json` bu kuralı `idpass browser` giriş akışıyla kurar. Normal kullanıcının giriş yöntemi değişmez.
Yöneticinin uygulaması bağlı değilse Keycloak önce uygulamayı bağlatır. Bu ilk giriş uygulamayı açmaz.
Yönetici sonra yeniden giriş yapar. Keycloak bu girişte parolayı ve yeni bir kodu ister.
Hatalı kod girilirse Keycloak oturum açmaz.
İstemci de yönetici belirtecini ayrıca denetler. Belirteçteki `amr` değerinde `pwd` ve `otp` birlikte olmalıdır.
Biri eksikse istemci belirteci siler. Durum `rejected` olur ve sonraki giriş parolayı yeniden ister.
Rol adı farklıysa kurucuya `adminRole: 'rol-adi'` seçeneğini verin.

## Yarım kalan kayıtların temizlenmesi

Bu iş yalnız sunucuda çalışır. Tarayıcıda çalıştırmayın.
`@atonota/idpass/cleanup` yolundan iki sınıf alın.
`KeycloakUserDirectory` Keycloak yönetim arayüzüne bağlanır.
`token` işlevi bir hizmet hesabının erişim anahtarını döndürür. Bu hesabın kullanıcıları görme ve silme izni olmalıdır.
`PendingAccountCleanup` e-postası doğrulanmamış hesapları kayıt zamanına göre seçer.
Hesabın yaşı `maxAge` süresini geçtiyse hesap aday olur. Süre milisaniye cinsindendir.
İş silmeden hemen önce hesabı yeniden okur. Hesap bu arada doğrulandıysa iş hesabı korur.
Dış dizine bağlı hesaplar (`federationLink`) silinmez. Anahtar günlüğe ve hata iletisine yazılmaz.

```js
import {PendingAccountCleanup, KeycloakUserDirectory} from '@atonota/idpass/cleanup'
const directory = new KeycloakUserDirectory({url:'http://localhost:8080', realm:'idpass-local', token: hizmetAnahtari})
const {removed, kept} = await new PendingAccountCleanup(directory, {maxAge: 24 * 3600_000}).run()
```
