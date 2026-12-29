# idpass

Keycloak tabanlı bağımsız giriş, kayıt ve hesap kurtarma paketi. Sunumdan bağımsız kullanıcı arayüzü (Headless UI) parola veya oturum anahtarını ekran durumuna taşımaz.

## Frappe bağlantısı

Frappe 16 kullanan uygulamada `@atonota/idpass/frappe` yolundan `fromFrappe` işlevini alın.
`fromFrappe(adapter, frappe.boot, {returnTo})` ile istemciyi oluşturun.
Bağlantı yalnız `frappe.boot.lang` değerini okur. Dönüş adresini uygulama yapılandırmasından alın.
Dil desteklenmiyorsa istemci Türkçe kullanır. Sunucu oturumu ayrıca doğrular.
Frappe kullanmayan uygulamalar doğrudan `Idpass` sınıfıyla çalışabilir.

### Sitenin saat dilimi

`idpass_cloud` kurulurken ve güncellenirken sitenin saat dilimine bakar. Alan boşsa `Europe/Istanbul` yazar. Dolu alanı değiştirmez. Alan boş kalırsa Frappe, Hindistan saatini kullanır. Bu durumda kayıtlar 2,5 saat ileri görünür. Başka bir saat dilimi için “System Settings” sayfasındaki “Time Zone” alanını değiştirin.

Var olan bir sitede alan boşsa güncelleme saati geri alır. Eski kayıtların saati değişmez. Daha önce çalışmış zamanlanmış işler en çok 2,5 saat bekler, sonra kendiliğinden sürer.

## Kullanım

Uygulamanızda keycloak-js 26 ile her istemci için ayrı bir Keycloak nesnesi oluşturun. Dönüş adresini uygulama ayarından okuyun. Kullanıcı girdisinden almayın.

```js
import Keycloak from 'keycloak-js'
import { Idpass } from '@atonota/idpass'
import { BrowserNavigator } from '@atonota/idpass/browser'
const adapter = new Keycloak({url:'http://localhost:8080', realm:'idpass-local', clientId:'idpass-local'})
const auth = new Idpass(adapter, {returnTo:'http://localhost:5173/', navigate: new BrowserNavigator().navigate})
const unsubscribe = auth.subscribe(state => console.log(state.status))
await auth.start()
// auth.login(), auth.register(), auth.switchAccount(), auth.resetPassword(), auth.changeEmail(), auth.account(), auth.refresh(), auth.logout()
// auth.login(), auth.register(), auth.resetPassword(), auth.changePassword(), auth.refresh(), auth.logout()
// auth.actions gösterilecek giriş eylemlerini verir. Kayıt kapalıysa "register" yer almaz.
// auth.login(), auth.register(), auth.switchAccount(), auth.resetPassword(), auth.account(), auth.refresh(), auth.logout()
// Korunan her işlemden önce: await auth.authorize()
// unsubscribe(), auth.close()
```

Giriş ve kayıt için sağlayıcıya yönlendirin. Durumlar `AuthState` sınıfında tanımlanır ve abonelere yalnız durum değişimi iletilir. Arayüz durumu tek başına sunucu yetkisi vermez.

## Dış sağlayıcıda vazgeçme

Kullanıcı dış sağlayıcının ekranında vazgeçebilir. O zaman Keycloak `access_denied` yanıtı döner.
İstemci bu yanıtı hata saymaz. Durum `cancelled` olur.
Durumdaki `options` listesi seçenekleri yeniden verir. Örneğin `['login', 'register', 'resetPassword']` gelir.
Kapalı kayıt ve kapalı parola sıfırlama listede görünmez.
Kullanıcı bir seçenek seçince ilgili işlevi çağırın. Örneğin `auth.login()` çağırın.
Vazgeçmeden sonra istemci kendiliğinden giriş yapmaz. Eski bir dönüş gelse de oturum açılmaz.
Bu durumda `auth.authorize()` ve `auth.refresh()` "Giriş gerekli" hatası verir.
Yanıttaki açıklama metni durum bilgisine ve günlüklere yazılmaz.
## Apple ile giriş

Uygulama Apple girişini açıkça izinli listeye ekler.

```js
const auth = new Idpass(adapter, {returnTo:'http://localhost:5173/', providers:['apple']})
await auth.loginWith('apple')
```

Keycloak, Apple girişini ek bir eklentiyle yapar. Dockerfile bu eklentiyi sabit sürüm ve özetle kurar.
Apple e-postayı yalnız ilk girişte gönderir. Gizli adres de olabilir.
Keycloak hesabı e-postayla değil, Apple kullanıcı numarasıyla bulur.
Sonraki girişte e-posta gelmese de aynı hesap açılır. Kayıtlı e-posta değişmez.
Apple kullanıcı numarası değişirse Keycloak eski hesabı bağlamaz. Eski hesaba erişilemez.
Aynı e-postalı başka bir hesap varsa Keycloak yeni hesap açmaz.
Apple anahtarı Keycloak kasasında `idpass_apple_private_key` adıyla durur.
Hizmet numarası, takım numarası ve anahtar numarası şu ortam değişkenlerinden gelir: `IDPASS_APPLE_SERVICE_ID`, `IDPASS_APPLE_TEAM_ID`, `IDPASS_APPLE_KEY_ID`.

## Aynı sayfadaki istemciler

Her istemci kendi durumunu ve dinleyicilerini tutar. Bir istemcinin girişi ötekini etkilemez.
Aynı Keycloak nesnesiyle yeni istemci kurarsanız eski istemci kapanır.
Kapanmış istemci yeni işlem kabul etmez. Her işlem "İstemci kapalı" hatasıyla reddedilir.
## Tarayıcısız başlatma

Ana paket `document`, `window` ve `location` nesnelerini okumaz. Bu yüzden paket sunucuda ve testte de yüklenir.
Tarayıcıyı yönlendirme işini sağlayıcılar yapar. Keycloak bağdaştırıcısı giriş ve kayıt sayfasına yönlendirir.
Parola sıfırlama sayfası için `navigate` seçeneğini verin. Tarayıcıda `@atonota/idpass/browser` yolundaki `BrowserNavigator` sınıfını kullanın.
Yönlendirme desteği yoksa işlem durumu değiştirmez. İşlem `IDPASS_NO_REDIRECT` kodlu, açıklamalı bir hata döner.
## Dış kimlik sağlayıcıları

Uygulama, sağlayıcı listesini Keycloak bağdaştırıcısından ayrı okur. Örneğin liste uygulamanın kendi sunucusundan gelir.
Listeyi okuyan işlevi `identityProviders` seçeneğiyle verin.
`await auth.identityProviders()` yalnız etkin ve giriş ekranında gizlenmemiş sağlayıcıları döndürür.
Her seçenekte yalnız `label` ve `action` alanı bulunur. Örneğin `{label: 'Google', action: 'idp:google'}` döner.
Kullanıcı bir seçeneği seçince `auth.loginWith(action)` çağırın.
İstemci tarayıcıyı Keycloak sayfasına yönlendirir. Keycloak kullanıcıyı seçilen sağlayıcıya gönderir.
Sağlayıcı kapalıysa ya da listede yoksa çağrı "Sağlayıcı kullanılamıyor" hatası verir.
İstemci listeyi her çağrıda yeniden okur. Bu yüzden eski yer imi kapalı sağlayıcıyı açamaz.
Aynı sağlayıcı listede bir kez kapalı görünürse istemci onu kapalı sayar.
Liste okunamazsa çağrı hata verir. Bu durumda hiçbir sağlayıcı çağrılmaz.
İstemci parola almaz.

## Alan adına göre giriş önerisi

Kullanıcı e-posta adresini yazınca `await auth.loginSuggestion(adres)` çağırın.
İstemci adresin alan adını sağlayıcı kaydındaki alan adlarıyla karşılaştırır.
Sağlayıcı kaydı, bağlı olduğu Keycloak kurumunun alan adlarını `domains` alanında taşır.
Yalnız `verified: true` olan alan adı sayılır.
Kayıtta `kc.org.domain` ayarı varsa yalnız o alan adı sayılır.
Alan adı birebir aynıysa çağrı `{label, action}` döner. Örneğin `{label: 'Microsoft', action: 'idp:microsoft'}` döner.
Benzer yazılmış alan adı, alt alan adı ya da başka alfabeden harf eşleşmez. Bu durumda çağrı `null` döner.
İki sağlayıcı aynı alan adını taşırsa istemci öneri vermez.
Öneri yalnız bir ipucudur. Öneri girişi başlatmaz ve kimlik kanıtı sayılmaz.
Kullanıcı öneriyi seçerse `auth.loginWith(action)` çağırın.
Kurum bilgisi yalnız Keycloak'ın doğruladığı anahtardan gelir.
Keycloak'ın kendiliğinden yönlendirmesi kapalıdır. Bunu `kc.org.broker.redirect.mode.email-matches` ayarı belirler.

## Sağlayıcı kesintisi

Bir sağlayıcı yanıt vermeyebilir. Bu durumda yalnız o sağlayıcı durur. Öteki sağlayıcılar çalışmaya devam eder.
Bunun için `ProviderOutages` sınıfını `outages` seçeneğiyle verin.

```js
import {ProviderOutages} from '@atonota/idpass/outages'
const outages = new ProviderOutages({threshold: 3, pause: 60000, storage: sessionStorage})
const auth = new Idpass(keycloak, {returnTo, identityProviders, outages})
```

- İstemci her sağlayıcının yanıtını ayrı sayar. `outages.report()` bu sayıları verir.
- Bir sağlayıcı art arda 3 kez hata verirse 60 saniye durur. Bu sayılar `threshold` ve `pause` seçenekleriyle değişir.
- Duran sağlayıcı `identityProviders()` listesinde görünmez.
- Duran sağlayıcıya istek gitmez. `loginWith` çağrısı "Sağlayıcı geçici olarak durduruldu" hatası verir.
- Bekleme bitince tek bir deneme isteği gider. Deneme başarılı olursa sağlayıcı yeniden açılır. Deneme başarısız olursa sağlayıcı yeniden durur.
- Kullanıcının vazgeçmesi kesinti sayılmaz.
- Kayıtta yalnız sayılar ve zamanlar durur. Parola, kod ve oturum anahtarı kaydedilmez.
## Microsoft kurumsal girişi

Uygulama Microsoft girişini izinli listeye ekler. İzinli kuruluşları da kendisi seçer.
Kuruluş numarası, Microsoft Entra ID içindeki kiracı numarasıdır (tenant ID).

```js
const auth = new Idpass(adapter, {
  returnTo:'http://localhost:5173/',
  providers:['microsoft'],
  organizations:{microsoft:['<kiracı numarası>']},
})
await auth.loginWith('microsoft')
```

Keycloak, Microsoft adreslerini yalnız izinli kiracı için kullanır. Ortak `common` adresi kullanılmaz.
Keycloak, yanıttaki imzayı ve yayıncı adresini denetler. Başka kuruluşun yanıtı hesap açmaz.
Her girişte Keycloak `tid` değerini kullanıcı kaydına `idp_tenant` olarak yazar. Bu alanı yalnız yönetici değiştirebilir.
İstemci, jetondaki `idp_tenant` değerini izinli listeyle karşılaştırır.
Değer listede yoksa istemci girişi reddeder. Durum `rejected` olur ve jetonlar silinir.
Değer eksikse ya da kimlik jetonuyla çelişirse de sonuç aynıdır.
Kuruluş doğrulanınca `auth.identity` içinde `organization` alanı görünür.
Kiracıya konuk olarak eklenen kişi o kiracının numarasıyla gelir. Microsoft bu kişiyi kiracının üyesi sayar.
Hesap, Keycloak'ın kalıcı kullanıcı numarasıyla eşleşir. Aynı e-postalı başka hesap varsa Keycloak yeni hesap açmaz.
Kiracı numarası `IDPASS_MICROSOFT_TENANT_ID`, uygulama numarası `IDPASS_MICROSOFT_CLIENT_ID` ortam değişkeninden gelir.
Uygulama sırrı Keycloak kasasında `idpass_microsoft_client_secret` adıyla durur. Sır depoya yazılmaz.
## Kurumsal kimliği kapatma

Kurum bir kişinin kurumsal kimliğini kapatabilir. Kurum bunu imzalı bir bildirimle haber verir.
Bildirim bir güvenlik olayı jetonudur (RFC 8417). Kurum jetonu `application/secevent+jwt` türüyle gönderir (RFC 8935).
Olay türü `account-disabled` ya da `account-purged` olur. Konu biçimi `complex` olur.
Konu, kişinin `iss_sub` kimliğini ve kurumun `opaque` numarasını taşır.

```js
import {OrganizationClosures, KeycloakClosureDirectory} from '@atonota/idpass/closures'

const closures = new OrganizationClosures({
  directory: new KeycloakClosureDirectory({url, realm, token: hizmetJetonu}),
  sources: [{
    provider: 'microsoft',
    organization: '<kiracı numarası>',
    issuer: 'https://login.microsoftonline.com/<kiracı numarası>/v2.0',
    audience: '<bildirim adresi>',
    verify: (token, {issuer, audience, maxTokenAge}) => jwtVerify(token, kurumAnahtarlari, {issuer, audience, maxTokenAge}),
  }],
})
const yanit = await closures.handle(istek)
```

Alıcı önce bildirimi denetler. İmza, yayıncı, alıcı adresi, süre ve kurum numarası uymalıdır.
Bildirim denetimden geçmezse alıcı 400 yanıtı verir. Bu durumda alıcı Keycloak'a hiç istek göndermez.
Bildirim geçerliyse alıcı Keycloak'ta yalnız bir hesabı arar. Bu hesap kurumsal kimliğe bağlıdır ve `idp_tenant` değeri aynı kurumdur.
Hesabın kendi parolası ya da geçiş anahtarı yoksa alıcı hesabı kapatır. Keycloak hesabın açık oturumlarını da sonlandırır.
Hesabın kendi giriş yöntemi varsa bu hesap kişinin bağımsız hesabıdır. Alıcı bu durumda yalnız kurum bağlantısını kaldırır.
Başka kurumların hesapları ve bağımsız hesaplar değişmez. Aynı bildirim ikinci kez gelirse alıcı yeni işlem yapmaz.
Keycloak yanıt vermezse alıcı 503 yanıtı verir. Kurum bildirimi sonra yeniden gönderir.
Hizmet hesabı `idpass-closures` istemcisidir. Bu hesap yalnız kullanıcı arama, görme ve yönetme yetkisi taşır.
İstemci sırrı Keycloak'ta durur ve depoya yazılmaz. Alıcı jetonu, parolayı ve kişisel bilgiyi günlüğe yazmaz.
## Kurum gruplarına bağlı roller

Keycloak, rolü kullanıcıya grup üyeliğiyle verir.
Onaylı grup ve rol çiftleri `keycloak.json` dosyasındadır.
Deneme kurumunda tek çift vardır: `/deneme-kurumu/okuyucular` grubu `okuma` rolünü alır.
`/deneme-kurumu/genel` grubunun rolü yoktur.

```js
import {Idpass, GroupRoles} from '@atonota/idpass'
const auth = new Idpass(adapter, {
  returnTo:'http://localhost:5173/',
  groupRoles:new GroupRoles({'/deneme-kurumu/okuyucular':['okuma']}),
})
```

Keycloak, erişim jetonuna `idpass_groups` ve `idpass_roles` alanlarını yazar.
İstemci bir rolü yalnız iki koşulda iletir. Jetonda onaylı grup ve o grubun rolü birlikte bulunmalıdır.
Uygulama onaylı çiftlerin rollerini `auth.approvedRoles` ile okur.
`await auth.roles()` çağrısı çiftler tanımlıysa aynı listeyi döndürür.
Diğer durumlarda bu çağrı mevcut alan rollerini ve varsa üyelik denetimini korur. Girişte rol yoksa değer boş listedir. Giriş yoksa değer `null` olur.
Yönetici çalışanı gruba ekleyebilir. Bu durumda `auth.refresh()` yeni rolü getirir.
Rol yalnız kimlik bilgisidir. Uygulama içi veri yetkisini uygulama kendisi verir.
## Dönüş adresi

Keycloak girişten sonra adrese tek kullanımlık değerler ekler. Örneğin yetki kodu `code` ve `state` değerleriyle gelir.
`auth.start()` bu değerleri adres çubuğundan ve tarayıcı geçmişinden siler.
İstemci uygulamanın kendi parametrelerini silmez. Örneğin `?theme=dark` adreste kalır.
İstemci yalnız `returnTo` yolundaki adresi temizler. Başka sayfalara dokunmaz.
## Uygulama teması ve görünüm ayrımı

Görsel değerleri kimlik durumundan ayrı olarak `ThemeConfig` veya `ThemeCatalog` ile tanımlayın.
`auth.view(...)` (veya `new AuthView(auth, ...)`) aynı giriş durumunu açık ve koyu temalarda aynı eylemlerle (`view.actions`) sunar.
`view.setTheme('dark')` yalnızca görsel temayı günceller; `auth.state` değişmez ve süren giriş süreci sıfırlanmaz.
## Sekmeler arası çıkış

Kullanıcı bir sekmede çıkış yapınca istemci öteki sekmelere haber verir.
Aynı uygulamanın açık sekmeleri de misafir durumuna döner.
Kanal adı sağlayıcı adresinden, Keycloak realm adından ve istemci kimliğinden oluşur.
Bu yüzden başka bir istemcinin çıkışı sizin oturumunuzu kapatmaz.
Mesaj yalnız durum bilgisini taşır. Örneğin `{type:'idpass:state', status:'guest'}` gönderilir.
Mesajda jeton, kullanıcı numarası veya adres bulunmaz.
Aynı cihazda iki kurum aynı uygulamayı kullanabilir.
Kurum, `organizations` ayarındaki kurum kimliğidir.
Kurumla giriş yapılmışsa mesaj bu kimliği de taşır.
Örneğin `{type:'idpass:state', status:'guest', organization:'kurum-a'}` gönderilir.
İstemci her mesajda kurum kimliğini denetler.
Mesaj başka kuruma aitse istemci mesajı yok sayar.
Bu yüzden bir kurumun çıkışı öteki kurumun oturumunu kapatmaz.
Tarayıcıda kanal kendiliğinden açılır. Kanalı kapatmak için `tabs:false` verin.
Tarayıcı dışında kanal için `tabs: name => new BroadcastChannel(name)` verin.
## İki uygulamada tek giriş

Her uygulama aynı Keycloak alanında kendi istemcisini kullanır. Her istemcinin dönüş adresi ayrıdır.
`keycloak.json` iki örnek istemci içerir: `idpass-local` (5173) ve `idpass-local-second` (5174).
İstemciyi `new Idpass(adapter, {returnTo, sharedSession: true})` ile oluşturun.
Bu ayarla `auth.start()` Keycloak'a parola sayfası göstermeden sorar.
Keycloak'ta geçerli bir oturum varsa ikinci uygulama parola istemeden açılır.
Sayfa yenilemeden denetlemek için `silentCheckUri` adresini verin. Bu adres dönüş adresiyle aynı kökte olmalıdır.
Bir uygulamada `auth.logout()` çağrılınca Keycloak ortak oturumu kapatır.
Sonra öteki uygulamada `auth.authorize()` "Yeniden giriş gerekli" hatası verir.
Bu durumda `auth.login()` Keycloak'ta yeniden parola ister.
Giriş, uygulama yetkisi vermez. Her uygulama kendi yetkisini ayrıca denetler.

## E-posta doğrulaması

Keycloak kayıtta e-posta doğrulamasını zorunlu tutar. Bağlantı yalnız kayıt adresine gider.
Bağlantı 15 dakika geçerlidir. Süresi biten bağlantı hesabı doğrulamaz.
Jetonda `email_verified` değeri doğru değilse istemci erişimi açmaz. Bu durumda durum `unverified` olur.
E-posta isteğe bağlıysa bu kural değişir. Ayrıntı "Uygulamaya verilen bilgiler" bölümündedir.
`unverified` durumunda kullanıcıyı yeniden `auth.login()` ile Keycloak sayfasına gönderin.

### Doğrulama e-postasını yeniden gönderme

Doğrulama iletisi gelmezse kullanıcı yeni ileti isteyebilir.
Bu seçenek yalnız `unverified` durumunda vardır.
`auth.verificationWait()` kalan bekleme süresini saniye olarak verir.
Değer `0` ise yeniden gönderme düğmesini açın.
Düğmeye basılınca `auth.resendVerification()` çağırın.
İstemci kullanıcıyı Keycloak doğrulama sayfasına gönderir. Keycloak iletiyi yalnız hesabın kayıtlı adresine yollar.
İstemci adres almaz ve adresi değiştirmez.
İki istek arasında 60 saniye bekleme vardır. Bu süre `keycloak.json` dosyasındaki `emailResendCooldownSeconds` ayarıdır.
Bekleme bitmeden yapılan çağrı yeni ileti oluşturmaz. Çağrı "Yeniden göndermek için bekleyin" hatası verir.
Hatanın `retryAfter` alanı kalan saniyeyi taşır. Bu süreyi kullanıcıya gösterin.
Keycloak da aynı süreyi sunucuda uygular. Sayfa yenilense bile ikinci ileti oluşmaz.
Keycloak sayfası bu durumda kalan süreyi Türkçe yazar.
Ayarı değiştirirseniz istemcide `verificationCooldown` seçeneğini aynı değere getirin.
`unverified` durumunda bekleme ekranını gösterin. Ekrana “Doğruladım” düğmesi koyun.
Kullanıcı düğmeye basınca `auth.checkEmail()` çağırın.
Bu çağrı Keycloak'tan yeni jeton ister. Onayı yalnız sunucunun yanıtından okur.
Kullanıcı sekmeye geri dönünce istemci aynı denetimi kendisi yapar.
Adres onaylıysa durum `authenticated` olur ve bekleme ekranı kapanır.
Adres onaylı değilse durum `unverified` kalır. Giriş tamamlanmaz.
Sunucuya ulaşılamazsa çağrı "E-posta durumu okunamadı" hatası verir. Durum değişmez.
Başlatma başarısız olursa yeni bir sağlayıcı ve istemci oluşturun.
Aynı sağlayıcıyla açılan istemciler tek başlatma sonucunu paylaşır.
Keycloak dönüşü yalnız bir kez işler. Sayfa yeniden açılınca yeni oturum oluşmaz.

## Başarısız giriş

Kullanıcı Keycloak sayfasında girişi iptal ederse durum `cancelled` olur.
Keycloak başka bir hata dönerse durum `error` olur.
Bu iki durumda giriş düğmesini hemen etkinleştirin. Yeni deneme için `auth.login()` çağırın.
Keycloak'ın ham hata metni duruma ve hata mesajına girmez.

## Kayıt

Kayıt ekranı e-posta, ad ve soyad ister. Bu alanları `keycloak.json` içindeki kullanıcı profili zorunlu tutar.
Keycloak her e-posta adresine tek hesap açar. Yeni hesap doğrulanmamış başlar.
Kullanıcı parolasını Keycloak ekranında belirler.
Aynı adresle yeni kayıt gelirse Keycloak hesap açmaz.

Oturum 5 dakika boş kalırsa Keycloak oturumu kapatır. Korunan işlemden önce `auth.authorize()` çağırın. Bu çağrı oturumu sunucuda yeniler ve boş kalma süresini sıfırlar. Süre dolduysa çağrı "Yeniden giriş gerekli" hatası verir. O zaman `auth.login()` çağırın. İstemci yeni girişte kullanıcıdan yeniden doğrulama ister. Toplam oturum süresi Keycloak varsayılanında kalır.

## Bağlı cihazlar ve açık oturumlar

Hesap ekranında `auth.sessions()` çağırın. Bu çağrı Keycloak hesap hizmetinden cihaz listesini alır.
Keycloak kişiyi erişim jetonundan bulur. Bu yüzden liste yalnız giriş yapan hesabın cihazlarını içerir.
Her cihazda `current` alanı vardır. Bu alan mevcut cihazı gösterir.
`lastAccess` alanı son etkinlik zamanını milisaniye olarak verir.
Liste oturum numarası ya da jeton içermez.
Listeyi `new ProtectedPage(auth, () => auth.sessions())` ile gösterin. Hesap değişince liste ekrandan silinir.
## Süresi geçen giriş sayfası

Giriş formu uzun süre açık kalırsa Keycloak formu kabul etmez.
Keycloak sayfası süre dolduğunu ve bilgilerin kullanılmadığını söyler.
Sayfadaki ilk seçenek girişi baştan başlatır.
Uygulamaya hatalı dönüş gelirse `auth.start()` durumu `expired` yapar.
Bu durumda `auth.login()` çağırın. İstemci yeni bir giriş akışı açar.
Eski dönüş adresi veya eski kod yeniden kullanılmaz.
## Oturum bitişi

İstemci Keycloak oturum olaylarını yerel duruma çevirir. Aboneler bitiş nedenini durumdan okur.
Durumda `reason` ve `relogin` alanları bulunur. Bu iki alan yalnız oturum bitince eklenir.

- Oturum bitince neden `session-expired` olur. Durum `expired` olur. `relogin` değeri `true` olur. Bu durumda `auth.login()` çağırın.
- Yalnız erişim anahtarının süresi dolarsa neden `token-expired` olur. `relogin` değeri `false` olur. Bu durumda `auth.authorize()` oturumu yenileyebilir.
- Keycloak açık oturumun kapandığını bildirirse neden `signed-out` olur. Durum `guest` olur. `relogin` değeri `true` olur.

Keycloak aynı bitişi birden çok kez bildirebilir. İstemci her bitişi abonelere bir kez iletir.
Durum parola, anahtar veya kullanıcı numarası taşımaz.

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
## Hesap değiştirme

Kullanıcı başka bir hesaba geçmek isterse `auth.switchAccount()` çağırın.
İstemci kullanıcıyı Keycloak'ın hesap seçme ekranına gönderir.
Hesabı Keycloak seçtirir. İstemci parola almaz.
Kullanıcı bir hesap seçerse oturum o hesapla sürer.
Kullanıcı seçimi iptal ederse çağrı "Hesap seçilmedi" hatası verir.
Bu durumda eski oturum sürer. Eski hesap yeni seçim sayılmaz.
## Oturum olayı sürümleri

Başka sekme veya istemci oturum olayı gönderebilir. Bu olayı `auth.receive(olay)` ile iletin.
İstemci olayı sürümüne göre çözer. Desteklenen sürümler `SESSION_EVENT_VERSIONS` listesindedir.
Sürüm 1 eski istemcilerin biçimidir. Örnek: `{version: 1, type: 'logout'}`.
Sürüm 2 güncel biçimdir. Örnek: `{version: 2, type: 'session', state: 'ended'}`.
Oturum bitti olayı durumu `guest` yapar. Süre doldu olayı durumu `expired` yapar.
Sürüm bilinmiyorsa istemci durumu değiştirmez. Bu durumda `receive` işlevi `false` döner.
## Dış hesabı bağlama

Örnek `deneme` sağlayıcısı kapalıdır. Yalnız yerel testler için açın.
İstemciye izin verilen sağlayıcıları `providers` ayarıyla verin. Örneğin `new Idpass(adapter, {returnTo, providers:['deneme']})` yazın.
Dış girişi `auth.loginWith('deneme')` başlatır. Listede olmayan sağlayıcıya istemci yönlendirme yapmaz.

Keycloak e-postaya güvenerek hesap açmaz. Hesapları da e-postaya bakarak kendiliğinden bağlamaz.
Dış hesap ilk kez gelince Keycloak `idpass-hesap-bagla` akışını çalıştırır. Bu akışta üç adım vardır:

1. Keycloak aynı e-postayla kayıtlı yerel hesabı bulur.
2. Kullanıcı bağlamayı onaylar.
3. Kullanıcı yerel parolasıyla yeniden giriş yapar.

Yeniden giriş başarılı olursa Keycloak dış kimliği yerel hesaba bağlar. Sonra iki giriş yolu aynı kullanıcı numarasını verir.
Yeniden giriş başarısız olursa hesaplar ayrı kalır. İstemcinin durumu `error` olur.
Sağlayıcının istemci sırrını Keycloak kasasına `deneme_client_secret` adıyla koyun. Sırrı dosyaya yazmayın.

## Parola sıfırlama

E-posta adresini değiştirmek için `auth.changeEmail()` çağırın. Keycloak önce parolayı yeniden sorar. Sonra yeni adrese bir bağlantı gönderir. Bağlantı açılana kadar eski adres geçerli kalır. Hesap numarası değişmez. `auth.email` yalnız doğrulanmış adresi verir. Arayüz kitaplığı adresi ve parolayı kendisi almaz.

“Parolamı unuttum” eylemi için `auth.resetPassword()` çağırın veya Keycloak giriş ekranındaki bağlantıyı kullanın.
İstemci e-posta ya da parola almaz; kullanıcıyı Keycloak `forgot-credentials` akışına (`login-reset-password.ftl`) yönlendirir.
Keycloak kayıtlı ve kayıtsız adres başvurularına aynı yansız yanıtı gösterir.
Süreli sıfırlama bağlantısı (15 dakika) yalnız kayıtlı adrese gönderilir. E-posta ile parola gönderilmez.
Bağlantı tek kullanımlıktır. Kullanıcı yeni parolayı kaydedince Keycloak bağlantıyı geçersiz kılar.
Aynı bağlantı yeniden açılırsa Keycloak `expiredActionMessage` iletisini gösterir. Eski parola da artık çalışmaz.
E-posta bağlantının yalnız bir kez kullanılabileceğini söyler (`atResetOnce`).
Parola yenileme başarıyla tamamlanınca `idpass-session-reset` olay dinleyicisi yalnız ilgili hesabın önceki oturumlarını kapatır. İkinci bir cihazdan korunan sayfa tekrar istendiğinde içerik temizlenir ve istemci yeni giriş (`prompt: 'login'`) ister. Başarısız yenilemeler veya başka hesapların oturumları etkilenmez.

## Giriş yöntemleri ve dış bağlantılar

Kullanıcı Google gibi bir dış hesap bağlantısını kaldırabilir. Son giriş yolu ise korunur.

```js
import { KeycloakAccount, SignInMethods } from '@atonota/idpass/account'
const methods = new SignInMethods(auth, new KeycloakAccount(adapter))
await methods.load()            // methods.state.methods listeyi verir
await methods.unlink('google')  // yalnız Keycloak bağlantısını kaldırır
```

1. İstemci kaldırmadan hemen önce yöntemleri Keycloak'tan yeniden sayar.
2. Parola, geçiş anahtarı ve bağlı dış hesaplar giriş yöntemi sayılır.
3. Tek kullanımlık kod gibi ikinci adımlar giriş yöntemi sayılmaz.
4. Başka yöntem yoksa istemci kaldırmayı reddeder. Hata kodu `LAST_SIGN_IN_METHOD` olur.
5. Bu durumda `methods.state.status` değeri `needsSecondMethod` olur. Ekranda kullanıcıdan ikinci bir yöntem isteyin.

İstemci dış sağlayıcıdaki hesabı silmez. Keycloak da sunucuda son giriş yolunu ayrıca korur.
## Hassas işlem öncesi kimlik yenileme ve cihaz kaldırma

Cihaz kaldırma gibi hassas işlemlerden önce istemci işlemin doğrulama düzeyini (`VerificationLevel`) okur ve mevcut oturum kanıtı eskiyse ya da düzeyi yetersizse Keycloak üzerinden ek doğrulama başlatır.

```js
import { KeycloakAccount, AccountDevices } from '@atonota/idpass/account'
const devices = new AccountDevices(auth, new KeycloakAccount(adapter))
await devices.load()               // devices.state.devices bağlı cihazları oturum anahtarı taşımadan verir
const level = devices.verificationLevel() // örn. {maxAge: 300, acr: ['1'], amr: []}
await devices.remove('cihaz-dizustu')     // gerekirse önce Keycloak doğrulaması başlatır, yeni kanıt sonrası kaldırır
```

1. `auth.verificationLevel('remove-device')` (veya `devices.verificationLevel()`) işlemin tazelik (`maxAge`) ve doğrulama düzeyi (`acr`, `amr`) kuralını döndürür.
2. Mevcut oturumdaki `auth_time`, `acr` ve `amr` değerleri düzeyi karşılıyorsa gereksiz yönlendirme yapılmaz.
3. Oturum eskiyse istemci `prompt: 'login'`, `maxAge` ve `acr` parametreleriyle Keycloak yönlendirmesi başlatır; parola veya kod istemciye girmez.
4. Kullanıcı ek doğrulamayı iptal ederse çağrı `REAUTH_CANCELLED` koduyla reddedilir ve cihaz kaldırılmaz.
5. Uygulama kendi paket ve yetki kurallarını `SensitiveActionGuard` üzerindeki `authorize(identity, operation)` seçeneğiyle kimlik doğrulamasından ayrı denetler.

### Yüksek riskte yeniden doğrulama

Risk değeri Keycloak kullanıcı kaydındaki `idp_risk` alanında durur. Bu alanı yalnız yönetici görür ve değiştirir.
Alan `low` ya da `high` değerini alır. Keycloak'taki `risk` ayarı değeri belirtece ekler.

```js
import { Idpass, RiskPolicy } from '@atonota/idpass'
const auth = new Idpass(adapter, {riskPolicy: new RiskPolicy({high: {maxAge: 60, acr: '2'}})})
auth.risk // 'high', 'low' ya da oturum yoksa null
```

1. İstemci riski yalnız doğrulanmış belirteçten okur.
2. Risk yüksekse işlemin düzeyi `high` düzeyine yükselir. Örneğin 5 dakikalık kural 1 dakikaya iner.
3. Ek doğrulama bitmeden `SensitiveActionGuard` işlemi çalıştırmaz.
4. İstemcinin gönderdiği risk değeri dikkate alınmaz.
5. Belirteçler çelişirse ya da değer tanınmazsa risk yüksek sayılır.
6. Varsayılan `high` düzeyi `{maxAge: 60}` değeridir.
7. `high` düzeyinde `amr` kullanmayın. Yöntemi `acr` düzeyiyle isteyin.
8. Adlı `acr` düzeyleri birleşemezse işlem reddedilir.

## Bağlı uygulamaların onayı

Kullanıcı bir uygulamaya verdiği onayı geri çekebilir. Diğer uygulamaların onayı değişmez.

```js
import { KeycloakConsents, ConnectedApps } from '@atonota/idpass/consent'
const apps = new ConnectedApps(auth, new KeycloakConsents(adapter))
await apps.load()              // apps.state.apps onaylı uygulamaları verir
await apps.revoke('muhasebe')  // yalnız bu istemcinin onayını siler
```

1. İstemci onayı istemci kimliğiyle (`clientId`) bulur.
2. İstemci silmeden hemen önce listeyi Keycloak'tan yeniden alır.
3. Onay yoksa istemci silmez. Hata kodu `CONSENT_NOT_FOUND` olur.
4. Keycloak bu uygulamada sonraki girişte yeniden onay ister.

İstemci uygulamanın kendi izinlerini ve verilerini değiştirmez. Bu izinler ve veriler uygulamaya aittir.
Hesap uç noktası için belirteçte `account` hedefi ve `manage-account` rolü gerekir.

## Hesap ekranı

Hesap ekranını açmak için `auth.account()` çağırın.
Hesap yönetimini Keycloak hesap ekranı yapar. İstemci parola veya hesap bilgisi almaz.
Oturum açıksa istemci kullanıcıyı Keycloak hesap ekranına gönderir.
Hesap ekranındaki geri bağlantı, kayıtlı dönüş adresine götürür.
Oturum yoksa istemci önce Keycloak giriş ekranını açar.
Bağlantı başka bir sunucuya giderse istemci bağlantıyı açmaz.
## Hesabı geçici dondurma

Yönetici bir hesabı yeni girişlere geçici olarak kapatabilir.

```js
const sonuc = await auth.freezeAccount(kullaniciNumarasi, {
  confirm: () => window.confirm('Hesap dondurulsun mu?'),
})
```

- `kullaniciNumarasi`, Keycloak'taki kalıcı kullanıcı numarasıdır.
- Uygulama önce `confirm` işleviyle soru sorar.
- Yönetici işlemi iptal ederse sonuç `cancelled` olur. Bu durumda hesap değişmez.
- Yönetici onay verirse idpass Keycloak oturumunu yeniler.
- Sonra Keycloak, yöneticinin `manage-users` yetkisini denetler.
- Yetki yoksa işlem durur ve hesap değişmez.
- Yetki varsa Keycloak hesabı kapatır. Sonuç `frozen` olur.
- Hesap kapanınca kullanıcı yeni giriş yapamaz.
- Yönetici kendi hesabını donduramaz.
- Parola Keycloak'ta kalır. idpass parolayı görmez ve saklamaz.

## Onaylı hesap silme

Sunucudaki silme işi onaylı talebi tamamlar. İş Keycloak yönetim bağlantısını kullanır.

```js
import { ApprovedAccountDeletion, KeycloakDeletionAccounts } from '@atonota/idpass/deletion'

const accounts = new KeycloakDeletionAccounts({ url, realm, token: servisAnahtari, withAccountLock })
const silme = new ApprovedAccountDeletion({ accounts })
const sonuc = await silme.run({ issuer, subject })
```

- `issuer` sağlayıcı adresidir. `subject` Keycloak'taki kalıcı kullanıcı numarasıdır.
- `token` işlevi servis hesabının erişim anahtarını verir. Bu hesapta `manage-users` yetkisi olmalıdır.

### Hesap kilidi

Hesap kilidi, aynı hesapta aynı anda yalnız bir işin çalışmasını sağlar. `withAccountLock` zorunludur. Bu işlevi sunucunuz verir.

```js
async function withAccountLock({ issuer, subject }, work) {
  const kilit = await kilitAl(`${issuer} ${subject}`)
  try {
    return await work({ signal: kilit.signal })
  } finally {
    await kilit.birak()
  }
}
```

- `kilitAl` sizin sunucunuzdaki kilit işlevidir. idpass bu işlevi vermez.
- Kilit bütün sunucularınızda ortak olmalıdır. Tek sunucunun belleğindeki kilit yetmez.
- Kilidin anahtarı `issuer` ve `subject` değerleridir.
- Silme onayını yazan işlem aynı kilidi almalıdır.
- İptali yazan işlem aynı kilidi almalıdır.
- Koruma kararını yazan işlem aynı kilidi almalıdır.
- İşlev `work` işini kilit açıkken bir kez çalıştırmalıdır. İşlev `work` sonucunu döndürmelidir.
- `withAccountLock` verilmezse iş kurulmaz. Hata `Hesap kilidi zorunludur` olur.
- Kilit alınamazsa hesap silinmez. Hata `Hesap kilidi alınamadı` olur.
- İş bütün okumaları, son denetimi, silmeyi ve teyidi kilit içinde yapar.
- Kilit süreli olabilir. Bu durumda `work` işine `signal` verin. Kilit düşünce `signal` değerini iptal edin.
- `signal` iptal olursa iş Keycloak'a istek göndermez. Hata `Hesap kilidi geçerli değil` olur.

### Silme koşulları

- Keycloak dört alanı tutar. Bu alanları yalnız yönetici görür ve değiştirir.
  - `idpassDeletionRequestedAt`: talebin zamanı.
  - `idpassDeletionVerifiedAt`: onayın zamanı.
  - `idpassDeletionCancelBefore`: iptal süresinin sonu.
  - `idpassDeletionHold`: koruma kararı.
- Koruma kararı varsa hesap silinmez. Sonuç `kept` ve neden `hold` olur.
- Talep onaylı değilse hesap silinmez. Neden `not-approved` olur.
- İptal süresi bitmediyse hesap silinmez. Neden `not-due` olur.
- İptal süresi onay zamanından sonra olmalıdır. Eski talebin süresi yeni talebe sayılmaz.
- Tarihler tam UTC biçiminde olmalıdır. Örnek: `2026-12-01T09:05:00.000Z`.
- Keycloak profilinde bu dört alan yoksa iş durur. Bu durumda hesap silinmez.
- Koruma alanı kayıtta varsa hesap korunur. Alanın değeri boş olsa da hesap korunur.
- Kayıt bozuksa iş durur. Örneğin kullanıcı numarası uyuşmazsa hesap silinmez.
- Bütün koşullar uygunsa iş kaydı silmeden hemen önce yeniden okur.
- Keycloak koşullu silme sunmaz. Bu yüzden iş hesap kilidi olmadan çalışmaz.
- Sonra Keycloak hesabı siler. Silme doğrulanınca sonuç `deleted` olur.
- Silinen kimlikle giriş yapılamaz. Keycloak bu kişinin oturumlarını da kapatır.
- idpass parolayı görmez ve saklamaz.

## Oturum açıkken parola değiştirme

Kullanıcı giriş yaptıysa `auth.changePassword()` çağırın.
İstemci kullanıcıyı Keycloak `UPDATE_PASSWORD` ekranına gönderir.
Giriş 5 dakikadan eskiyse Keycloak önce mevcut parolayı yeniden sorar.
Keycloak yeni parolayı kaydeder ve kullanıcıyı uygulamaya geri gönderir.
Sonucu `auth.passwordChange` alanından okuyun.
Bu alan `success`, `cancelled`, `error` ya da `null` değerini alır.
Kullanıcı yarıda vazgeçerse Keycloak önceki parolayı korur.
Uygulama parolayı hiç görmez ve saklamaz.
İstemci kurtarma iletilerini işlem türüne göre sayar. Varsayılan sınır 15 dakikada 3 istektir.
Sınır aşılınca istemci Keycloak formunu açmaz. Bu yüzden yeni ileti gitmez. Yanıt yine aynı `guest` durumudur.
Sınırı `recoveryLimit: {max, windowSeconds}` ayarıyla değiştirebilirsiniz. Sayaç yalnız zaman bilgisini tarayıcı deposunda tutar.
Keycloak giriş ekranındaki bağlantı bu sayaçtan geçmez. Sunucu tarafı sınır için ayrı Keycloak ayarı gerekir.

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

Giriş ve kayıtta dil seçmek için kurucu seçeneklerine `locale: 'tr-TR'` `locale: 'en-GB'` veya `locale: 'ar'` ekleyin. Desteklenmeyen bir değer Türkçeye döner. Dil belirtilmezse seçimi Keycloak yapar.

Arapça sağdan sola yazılır. `app.direction` değeri sayfanın yönünü verir: `'rtl'` ya da `'ltr'`. Bu değeri sayfanın `dir` özniteliğine yazın. `app.codeDirection` değeri her dilde `'ltr'` olur. Doğrulama kodu alanına bu değeri verin. Böylece kod haneleri ters çevrilmez.

Hata iletisini `auth.notice` alanından okuyun. Durum `expired` ya da `error` olunca bu alan bir metin taşır. Öteki durumlarda değeri `null` olur. Bilinen Keycloak kodları dil sözlüğüyle eşleşir. Örneğin süresi dolan oturum için "Oturumunuzun süresi doldu. Devam etmek için yeniden giriş yapın." görünür. Bilinmeyen bir kod gelirse genel bir ileti görünür. Sağlayıcının kodu ve teknik ayrıntısı ekrana çıkmaz.
Giriş ekranındaki tüm alan, düğme ve bağlantılara pozitif `tabindex` kullanılmadan doğal `Tab` sırasıyla ulaşılır. Alan içinden `Enter` veya gönder düğmesinde `Enter`/`Space` ile form gönderilir; boş alan ya da sunucu doğrulama hatasında odak ilgili alanda kalır ve belge başına kaçmaz.

Parola kurtarma e-postası da bu dili kullanır. İstemci kurtarma adresine `kc_locale` değerini ekler. Keycloak bu değeri hesapta kayıtlı eski dilden önce kullanır. E-postadaki bağlantı dile göre değişmez. Bir satırın çevirisi eksikse Keycloak önce Türkçe, sonra İngilizce metni kullanır.

## Masaüstü girişi

Masaüstü uygulaması girişi sistem tarayıcısında açar. Uygulama parolayı hiç görmez.

1. Uygulama `idpass/desktop` paketinden bir `DesktopLogin` nesnesi oluşturur.
2. `openBrowser` işlevi adresi sistem tarayıcısında açar.
3. `resume` işlevi dönüş adresini pencerenin keycloak-js bağdaştırıcısına verir.
4. Uygulama bu nesneyi `Idpass` kurucusuna `desktop` seçeneğiyle verir.

```js
import {Idpass} from '@atonota/idpass'
import {DesktopLogin} from '@atonota/idpass/desktop'

const desktop = new DesktopLogin({openBrowser, resume})
const idpass = new Idpass(keycloak, {returnTo, desktop})
```

Girişte idpass `127.0.0.1` üzerinde geçici bir dinleyici açar. Keycloak sonucu bu dinleyiciye gönderir. Sonuç yalnız girişi başlatan pencereye ulaşır. Durum değeri tutmayan yanıtı dinleyici reddeder.

Dinleyici dört durumda kapanır:

- Doğru yanıt gelince.
- Kullanıcı Keycloak ekranında girişi iptal edince.
- Uygulama `cancelLogin()` çağırınca ya da pencere kapanınca.
- Varsayılan 5 dakikalık süre dolunca.

İptal edilen giriş hata vermez. Durum “guest” olur. Keycloak istemcisinde dönüş adresi olarak `http://127.0.0.1` kayıtlı olmalıdır. Canlı Keycloak ile bu akış henüz denenmedi.

## Giriş yanıtının doğrulanması

İstemci keycloak-js kitaplığının çözdüğü belirteçleri denetler. Belirteç bu kimlik alanından ve bu istemci için verilmiş olmalıdır. Süresi de geçmemiş olmalıdır. Başka uygulama için verilen yanıt oturum açmaz. Bu durumda istemci belirteçleri siler ve durumu `rejected` yapar.
Görünüm yalnız `status` ve `authenticated` değerlerini alır. Kişiyi eşleştirmek için `auth.identity` değerini okuyun. Bu değer yalnız sağlayıcı adresini (`issuer`) ve kalıcı kullanıcı numarasını (`subject`) taşır. Uygulama yetkisini sunucuda ayrıca denetleyin.

### Sunucuya korumalı istek

Keycloak’ta uygulama için bir “Audience” eşlemesi ekleyin.
Erişim jetonundaki `aud` listesine uygulamanın istemci kimliğini ekleyin.
Sunucu hem hedefi hem isteği yapan istemciyi (`azp`) doğrular.

Uygulama her korumalı istekte erişim jetonunu sunucuya gönderir. Jeton `Authorization: Bearer` başlığında gider. Örneğin keycloak-js jetonu `keycloak.token` alanında tutar. İstekten önce `auth.authorize()` çağırın. Bu çağrı jetonu Keycloak'ta yeniler.

Sunucu jetonu `IdentityTokenVerifier` ile doğrular:

```js
const verifier = IdentityTokenVerifier.forClient(realm, 'idpass-local', {authServerUrl, library: jose})
const {issuer, subject} = await verifier.verifyAccessToken(token)
```

Sunucu kişiyi `subject` değerinden tanır. Jeton başka bir istemci için verilmişse çağrı hata verir. Kimlik jetonu da hata verir. Süresi geçmiş ve sahte imzalı jeton da hata verir. Hata alan istekte sunucu 401 yanıtı versin.

Bu denetim yalnız kişiler için açılan istemcide kullanılır. Örneğin `idpass-local` böyle bir istemcidir. Sunucu oturum listesini sormaz. Bu yüzden çıkıştan sonra da eski jeton süresi bitene kadar geçer. Keycloak bu süreyi varsayılan olarak 5 dakika tutar.

Çıkış yalnız bu cihazın oturumunu kapatır. `auth.logout()` önce yerel oturumu geçersiz kılar. Sonra Keycloak çıkışını kayıtlı dönüş adresiyle tamamlar. Korunan sayfayı `new ProtectedPage(auth, yukle)` ile açın. Oturum kapanınca sayfa içeriği silinir. Eski oturumla gelen geç yanıt gösterilmez.

## Girişten sonra hedef ekrana dönüş

Kullanıcı girişten sonra istediği ekrana dönebilir. Bunun için iki ayar gerekir.

1. Kurucuya izinli ekranları verin. Örnek: `screens: ['/profile']`.
2. Girişi ekranın yoluyla başlatın. Örnek: `auth.login({returnPath: '/profile'})`.

`new ProtectedPage(auth, yukle, {path: '/profile'})` bu yolu girişe kendisi ekler.
İstemci yolu bu girişe ait tek kullanımlık bir kayıtta tutar. Kayıt oturum deposundadır ve 30 dakika geçerlidir.
Keycloak'a giden dönüş adresi değişmez. Dönüşte istemci kaydı siler ve ekranı açar.
Yol listede yoksa istemci başlangıç ekranını açar. Başka alan adı içeren yol da başlangıç ekranına döner.
Tek sayfalı uygulamada ekranı kendi yönlendiricinizle açmak için `route: path => router.replace(path)` verin.

## Başka cihazdaki oturumu kapatma

Kullanıcı kaybolan cihazın oturumunu başka bir cihazdan kapatabilir.
Önce `await auth.openSessions()` ile açık oturumları listeleyin.
Listede oturum numarası ve oturum anahtarı yoktur.
Sonra seçilen öğeyi `await auth.endSession(oturum)` çağrısına verin.
İstemci seçilen oturumun aynı hesaba ait olduğunu denetler.
Keycloak listesinde bulunmayan oturum için silme isteği gitmez.
Yalnız seçilen oturum kapanır. Diğer oturumlar sürer.
Kapanan cihaz bir sonraki korunan işlemde yeniden giriş ister.
Bu cihazdan çıkmak için `auth.logout()` kullanın.
Parola değişikliği zorunlu değildir.
Testte istek işlevini `fetch` seçeneğiyle verin.
## Doğrulama uygulaması

Üye giriş yaptıktan sonra `auth.configureAuthenticator()` çağırın.
Bu çağrı Keycloak'un kendi kurulum sayfasını açar.
Üye uygulamayı bağlar ve üretilen kodu girer.
Keycloak yöntemi ancak ilk geçerli koddan sonra kaydeder.
Sonraki girişte Keycloak bu uygulamanın kodunu ister.
Üye sayfayı kapatırsa hesaba yeni yöntem eklenmez.
Üye "İptal" düğmesine basarsa da yöntem eklenmez.
Dönüşte `auth.lastAction` değeri sonucu gösterir.
Örneğin `{action: 'CONFIGURE_TOTP', status: 'cancelled'}` döner.
Gizli anahtar ve kodlar uygulamaya gelmez.
Keycloak hesap ekranı da aynı kurulum seçeneğini gösterir.

## Ortak çıkış bildirimleri

Keycloak üzerinde ortak çıkışa katılan uygulamaların arka kanal çıkış adresini (`backchannel.logout.url`) kaydedin ve `backchannel.logout.session.required` ayarını açık tutun.
Her uygulamada `LogoutReceiver.forClient(realm, clientId, {authServerUrl})` veya `new LogoutReceiver({issuer, clientId, logoutUrl})` ile ayrı bir alıcı oluşturun ve `new Idpass(adapter, {returnTo, logoutReceiver})` ile istemciye bağlayın.
Alıcı Keycloak `certs` uç noktasındaki anahtarlarla `logout_token` imzasını, hedef uygulamayı ve oturum kimliğini doğrular; yalnız aynı oturuma katılan uygulamaların ilgili kullanıcı oturumunu kapatır, başka kullanıcının oturumuna dokunmaz ve oturum anahtarlarını günlüğe yazmaz.

### Kapatılan hesabın oturumlarını uygulamalara bildirme

Bir hesap kapatıldığında (`enabled: false`), `@atonota/idpass/logout` (veya `@atonota/idpass`) yolundan `KeycloakClosedAccountSessions` ve `AccountClosureNotifier` sınıflarını kullanın.
`KeycloakClosedAccountSessions` kapatılan hesabı ve ona bağlı açık oturumları Keycloak yönetim uç noktasından (`view-users` yetkili hizmet anahtarıyla) okur.
`AccountClosureNotifier.forRealm(realm, {authServerUrl, sessions, signingKey})` yalnız kapatılan hesabın katıldığı hedef uygulamalara ve kendi kurum sınırına (`idp_tenant`) uyan alıcılara o uygulamanın kendi `logout_token` çıkış bildirimini tek seferde gönderir; başka kurumun uygulamasına bildirim göndermez, başarısız bildirimi yeniden denemez ve belirteç veya oturum anahtarını günlüğe yazmaz.

## Tüm cihazlardan çıkış

Kullanıcı bütün cihazlarındaki oturumları tek işlemle kapatabilir.
Uygulama `auth.logoutAll()` çağrısını yapar.
İstemci önce oturumu Keycloak'ta yeniler.
Sonra Keycloak hesap hizmetine `DELETE /realms/<alan>/account/sessions` isteği gönderir.
Keycloak kişiyi isteğin erişim anahtarından bulur. Bu yüzden başka hesabın oturumu kapanmaz.
Son olarak istemci bu cihazın oturumunu normal çıkışla kapatır.
Diğer cihazlar sonraki `auth.authorize()` çağrısında "Yeniden giriş gerekli" hatası alır.
Hesap hizmeti hata verirse çağrı "Kimlik işlemi tamamlanamadı" hatası verir. Bu durumda oturumlar açık kalır.
Erişim anahtarında `account` hizmetinin `manage-account` yetkisi olmalıdır. Keycloak bu yetkiyi varsayılan olarak verir.
## Google ile giriş

Keycloak ayarında `google` adlı bir dış kimlik sağlayıcısı vardır.
İstemciyi kurarken izinli sağlayıcıları verin: `new Idpass(adapter, {returnTo, providers: ['google']})`.
Google girişini `auth.loginWith('google')` ile başlatın. Listede olmayan sağlayıcı reddedilir.
Dönüşte Keycloak, belirtece `identity_provider` değerini ekler.
İstemci bu değeri izinli listeyle karşılaştırır. Değer eşleşmezse oturum açılmaz.
Eşleşirse `auth.identity` değeri `issuer`, `subject` ve `provider` bilgilerini taşır.
Kaydı `issuer` ve `subject` ile eşleştirin. Aynı Google hesabı her girişte aynı `subject` değerini alır.

Keycloak, her yeni Google hesabı için tek bir hesap açar.
Aynı e-posta adresiyle başka bir hesap varsa Keycloak hesapları birleştirmez. Giriş durur.
Google istemci numarasını `IDPASS_GOOGLE_CLIENT_ID` ortam değişkeni verir.
Gizli anahtarı Keycloak kasasında `idpass_google_client_secret` adıyla tutun. Anahtarı depoya yazmayın.

## Adres değişikliği uyarısı

Keycloak yeni adresi onaylayınca `UPDATE_EMAIL` olayını kaydeder. Bu olay yalnız yeni kutudaki bağlantı açılınca oluşur.
`@atonota/idpass/notices` yolundan `EmailChangeNotifier` ve `KeycloakEventSource` sınıflarını alın.
`KeycloakEventSource` olayları Keycloak yönetim adresinden okur. Erişim anahtarını `view-events` yetkili hizmet hesabı verir.
`EmailChangeNotifier` eski adrese tek bir güvenlik uyarısı gönderir. Posta göndermek için `send({to, subject, text})` işlevini siz verin.
Uyarıda yeni adres, bağlantı ve kod yoktur. Bekleyen istek için uyarı gitmez. Modül hesap bilgisini değiştirmez.

```js
import {EmailChangeNotifier, KeycloakEventSource} from '@atonota/idpass/notices'
const source = new KeycloakEventSource({url: 'http://localhost:8080', realm: 'idpass-local', token: adminToken})
const notifier = new EmailChangeNotifier({send: mail})
await notifier.drain(source)
```
## Yeni cihaz girişi uyarısı

Keycloak her girişi `LOGIN` olayı olarak kaydeder. Olaylar 25 ay saklanır.
Olay kaydında IP adresi ve zaman bulunur. Kayıtta parola, kod ve belirteç bulunmaz.
Keycloak oturum yenilemesini `REFRESH_TOKEN` olayı olarak kaydeder.
`@atonota/idpass/alerts` modülü bu olayları sunucuda okur. Modül tarayıcıda çalışmaz.
Modül tarayıcı bilgisini ve IP adresini birleştirir. Sonra bu değerden bir özet üretir.
Kişi, sağlayıcı adresi ve kalıcı kullanıcı numarasıyla eşleşir.

Modül her olay için bir sonuç ve bir risk düzeyi verir.
Yeni cihazdan giriş yüksek risklidir. Bu olayda `risk` değeri `high` olur.
Bilinen cihaz ve oturum yenilemesi düşük risklidir. Bu olayda `risk` değeri `low` olur.

Modül her olay için şu sonuçlardan birini verir:

- Kişinin ilk cihazı için sonuç `first-device` olur. Modül uyarı göndermez.
- Cihaz daha önce görüldüyse sonuç `known` olur. Modül uyarı göndermez.
- Cihaz yeniyse sonuç `alerted` olur. Modül doğrulanmış adrese uyarı gönderir.
- Adres doğrulanmamışsa sonuç `unverified` olur. Modül uyarı göndermez.
- Olayda tarayıcı ve IP bilgisi yoksa sonuç `undefined-device` olur. Modül uyarı göndermez.
- Olay daha önce işlendiyse sonuç `duplicate` olur. Modül ikinci uyarı göndermez.
- Olay oturum yenilemesiyse sonuç `routine` olur. Modül uyarı göndermez.
  Yenileme cihazı öğretmez. Bu yüzden sonraki yeni cihaz girişi yine uyarı verir.

Her riskli olay en çok bir uyarı üretir.
Uyarı, kişiden girişi incelemesini ister.
Uyarıda giriş zamanı ve tarayıcı yazar. Uyarıda bağlantı yoktur.
IP adresinin yalnız ilk bölümü yazar. Örneğin `198.51.100.23` adresi `198.51.100.x` olarak görünür.
Parola, doğrulama kodu ve oturum numarası uyarıya ve kayda girmez.
Gönderim başarısız olursa modül olayı işlenmiş saymaz. Sonraki okumada olay yeniden denenir.

```js
import {KeycloakAdmin, MemoryDeviceRegistry, NewDeviceAlerts, SmtpMailer} from '@atonota/idpass/alerts'
const keycloak = new KeycloakAdmin({url:'http://localhost:8080', realm:'idpass-local', token: hizmetAnahtariAl})
const mailer = new SmtpMailer({host:'idpass-mail', port:1025, from:'no-reply@idpass.local'})
const alerts = new NewDeviceAlerts({keycloak, mailer, registry: new MemoryDeviceRegistry()})
await alerts.poll()
```

`hizmetAnahtariAl` işlevi `idpass-alerts` hizmet hesabının erişim anahtarını döndürür.
Bu hesabın yalnız `view-events` ve `view-users` yetkisi vardır. Hesabın parolası depoda yoktur.
Keycloak parolayı ilk açılışta üretir. Parolayı yönetim ekranından alın.
`MemoryDeviceRegistry` bilgiyi bellekte tutar. Üretimde aynı yöntemleri taşıyan kalıcı bir kayıt verin.
## Uygulama kaydının doğrulanması

Uygulama tanımını `connect` işleviyle kullanın. İşlev `@atonota/idpass/registration` yolundadır.

```js
import Keycloak from 'keycloak-js'
import { connect } from '@atonota/idpass/registration'
const auth = connect({url:'http://localhost:8080', realm:'idpass-local', clientId:'idpass-local', redirectUri:'http://localhost:5173/'}, Keycloak)
```

Uygulama kimliği (`clientId`) ve dönüş adresi (`redirectUri`) zorunludur.
İstemci tanımı önce denetler. Tanım geçerliyse Keycloak nesnesini oluşturur.
Tanım eksikse işlev hata verir. Bu durumda ağ isteği başlamaz.
Web uygulaması gizli anahtar taşımaz. Tanımda `clientSecret` varsa işlev hata verir.
Uygulamanın iş izinlerini ve verilerini bu paket yönetmez.
## Sunucudan gelen çıkış bildirimi

Keycloak bir oturumu kapatınca uygulamanın sunucusuna çıkış bildirimi gönderir.
Bu bildirimi `@atonota/idpass/logout` yolundaki `LogoutRelay` sınıfı karşılar.
Sınıf bildirimi yalnız hedef istemciye iletir.

1. Sunucuda `new LogoutRelay({issuer, verify})` ile aktarıcıyı oluşturun.
2. `issuer` değerine Keycloak kimlik alanının adresini yazın.
3. `verify` işlevini sağlayıcı kitaplığıyla kurun. Örneğin `jose` kitaplığını kullanın.
4. Her istemci için `relay.register(clientId, dinleyici)` çağırın.
5. Gelen `logout_token` değerini `await relay.receive(token)` ile verin.

Örnek doğrulayıcı şöyledir:

```js
import {createRemoteJWKSet, jwtVerify} from 'jose'
const keys = createRemoteJWKSet(new URL(issuer + '/protocol/openid-connect/certs'))
const relay = new LogoutRelay({issuer, verify: (token, options) => jwtVerify(token, keys, options)})
```

Kitaplık imzayı, kaynağı (`iss`) ve hedefi (`aud`) denetler. Aktarıcı da bu değerleri yeniden denetler.
Bildirim başka bir uygulamaya aitse hiçbir dinleyici olay almaz.
Bu durumda `receive` "Geçersiz çıkış bildirimi" hatası verir. Yanıt olarak 400 dönün.
Keycloak aynı bildirimi yeniden gönderebilir. Dinleyici yine tek olay alır.
Olay yalnız `type`, `issuer`, `subject` ve `session` değerlerini taşır. Belirteç olaya girmez.
Aktarıcı uygulamanın oturum deposuna yazmaz. Oturumu dinleyicide uygulama kendisi kapatır.

Aktarıcı her bildirimin sonucunu uygulama ve oturumla birlikte saklar.
Dinleyici işini bitirince uygulama yanıt vermiş sayılır.
Aktarıcı her uygulamanın yanıtını en çok `answerTimeout` milisaniye bekler. Varsayılan süre 10000'dir.
Bir uygulama bu sürede yanıt vermezse `receive` "Çıkış bildirimine yanıt bekleniyor" hatası verir.
Bu durumda Keycloak'a başarılı yanıt dönmeyin. Çıkış henüz tamamlanmadı.
Yanıt vermeyen uygulamaları `relay.pending()` listeler.
Yanıt veren uygulamaları `relay.completed()` listeler.
Bütün sonuçları `relay.deliveries()` listeler.
Her kayıt `clientId`, `subject`, `session` ve `status` değerlerini taşır.
`status` değeri `pending`, `completed` veya `failed` olur.
Yanıtsız uygulama, yanıt verene kadar tamamlananlar listesine girmez.

Uygulama olayı tarayıcıya iletebilir. Bu durumda olayı `auth.receive(olay)` ile verin.
İstemci olayı yalnız kendi oturumuna aitse uygular.
Oturumu olaydaki `session` değeri belirler. Bu değer belirteçteki `sid` değeridir.
Olay başka bir oturuma aitse istemci durumu değiştirmez. Bu durumda `receive` işlevi `false` döner.
Olay bu oturuma aitse durum `guest` olur. Durumdaki `relogin` değeri `true` olur.
Bundan sonra istemci yenileme isteği göndermez. Kullanıcı yeniden giriş yapmalıdır.
Keycloak birden çok sunucuyla çalışabilir. Bir sunucu kapanan oturumu henüz silmemiş olabilir.
Bu sunucunun geç gelen yenileme yanıtı da kapanan oturumu açmaz.
## Bekleyen çıkış bildirimini yeniden gönderme

Bir uygulama çıkış bildirimine yanıt vermeyebilir. Örneğin uygulama o sırada kapalı olabilir.
Aktarıcı bu uygulamayı kayıt deposunda bekliyor diye tutar.
Yanıt veren uygulama onaylı diye kaydedilir.

1. Aktarıcıyı `new LogoutRelay({issuer, verify, store, authorize})` ile oluşturun.
2. `store` için kendi deponuzu verin. Vermezseniz `MemoryLogoutStore` kullanılır.
3. `authorize(istek)` işlevi yöneticinin yetkisini denetler. İzin için `true` dönmelidir.
4. Başarısız bildirimleri `await relay.pendingResends()` ile listeleyin.
5. Yönetici `await relay.resend({id, clientId})` ile bildirimi yeniden gönderir.

`id` değeri bildirimin işlem numarasıdır. Bu değer Keycloak belirtecindeki `jti` değeridir.
Yeniden gönderilen bildirim aynı işlem numarasını taşır.
Dinleyici ikinci değer olarak `{id, attempt}` alır. `attempt` kaçıncı deneme olduğunu gösterir.
Onaylı uygulama bildirimi tekrar almaz. Yalnız bekleyen uygulama alır.
Dinleyici hatasız biterse kayıt onaylı olur ve bekleme biter.
Yetki yoksa `resend` "Yeniden gönderme yetkisi yok" hatası verir. Hiçbir uygulama bildirim almaz.
Bekleyen kayıt yoksa `resend` "Bekleyen çıkış bildirimi yok" hatası verir.
Uygulama yine yanıt vermezse `resend` "Çıkış bildirimi iletilemedi" hatası verir. Kayıt beklemede kalır.
Devam eden gönderimler `relay.pending()` listesinde kalır. Aktarıcı aynı bildirimi eş zamanlı göndermez.
Kayıt belirteci tutmaz. Her Keycloak alanı kendi kayıtlarını kullanır.
Aktarıcı kendiliğinden yeniden göndermez. Yeniden gönderimi yönetici başlatır.
Kendi deponuz `get(issuer, id, clientId)`, `save(kayıt)` ve `list()` işlevlerini taşımalıdır.
## Telefon numarası doğrulaması

Telefon doğrulamasını uygulama sunucusunda yapın. Tarayıcıda kod üretmeyin.
`@atonota/idpass/phone` yolundan `PhoneVerification` sınıfını alın.
Sınıfa bir gönderici ve bir kullanıcı dizini verin.
Gönderici kodu kısa mesajla iletir. Kullanıcı dizini sonucu Keycloak kullanıcısına yazar.

```js
import { PhoneVerification, KeycloakPhoneDirectory } from '@atonota/idpass/phone'
const directory = new KeycloakPhoneDirectory({url:'http://localhost:8080', realm:'idpass-local', accessToken})
const phones = new PhoneVerification({sender, directory})
await phones.request({identity, phone:'+905320000001', operation:'verify-phone'})
const result = await phones.confirm({identity, phone:'+905320000001', operation:'verify-phone', code})
```

1. Kişiyi `auth.identity` değeriyle belirleyin.
2. `request` çağrısıyla kod isteyin. Kod 6 haneli olur.
3. Kullanıcı kodu yazınca `confirm` çağrısını yapın.

Kod yalnız istendiği kişi, numara ve işlem için geçerlidir.
Başka numaraya gönderilen kod doğrulamayı başarısız bırakır.
Kod 5 dakika geçerlidir ve yalnız bir kez kullanılır.
5 yanlış denemeden sonra kod geçersiz olur.
Yeni kod istenirse eski kod geçersiz olur.

Bellekte kodun kendisi tutulmaz. Yalnız anahtarlı özeti tutulur.
Kod, numara ve anahtar günlüğe ve hata iletisine yazılmaz.
Doğrulanan numara Keycloak kullanıcısında `phone_number` alanına yazılır.
`phone_number_verified` alanı da `true` olur.
Kullanıcı bu iki alanı kendisi değiştiremez. Alanlar `keycloak.json` içinde tanımlıdır.
Dizin için `manage-users` yetkili bir hizmet hesabı belirteci kullanın.
Ekranda profil özeti göstermek için `new ProfileSummary(auth, {name: true, picture: true})` oluşturun veya kurucuya `profile: {name: true, picture: true}` verip `auth.profile` değerini okuyun. Görünen ad ve resim yalnız açık izinle seçilir; oturum durumu ve gizli belirteçler bu görünüm nesnesine girmez.
Çıkış yalnız bu cihazın oturumunu kapatır. `auth.logout()` önce yerel oturumu geçersiz kılar. Sonra Keycloak çıkışını kayıtlı dönüş adresiyle tamamlar.

Çıkıştan sonra açılacak adres kayıtlı listeden seçilir. Liste `returnTo` adresiyle başlar. Ek adresleri kurucuya `logoutTargets: ['https://ornek.com/hosca-kal']` biçiminde verin. Bu adresleri Keycloak istemcisinin `post.logout.redirect.uris` ayarına da ekleyin. `auth.logout(adres)` yalnız listedeki adresle birebir eşleşen adresi açar. Listede olmayan adres istenirse ana sayfa açılır. Örneğin `https://kotu.example/` istenirse tarayıcı `returnTo` adresine döner.

Korunan sayfayı `new ProtectedPage(auth, yukle)` ile açın. Oturum kapanınca sayfa içeriği silinir. Eski oturumla gelen geç yanıt gösterilmez.
## Uygulamaya verilen bilgiler

Uygulamanın istediği bilgileri kurucuda `scopes` seçeneğiyle yazın. Örnek:

```js
new Idpass(keycloak, {returnTo, scopes: {
  profile: {required: true, purpose: 'Siparişte adınızı gösteririz.'},
  email: {required: false},
}})
```

- `disclosure()` her bilgiyi okunur bir adla verir. Zorunlu ve isteğe bağlı bilgiler ayrı listede durur.
- Her bilginin yanında amacı yazar. Amaç yazılmazsa idpass hazır bir açıklama kullanır.
- `sharedData()` yalnız oturum açıkken bilgi verir. Uygulama yalnız istediği bilgileri alır.
- Keycloak e-postayı onaylamadıysa e-posta uygulamaya verilmez.
- E-posta isteğe bağlıysa onaysız e-posta girişi engellemez.
- E-posta zorunluysa ya da `scopes` yazılmadıysa onaysız e-posta girişi engeller.
## Mobil uygulamadan giriş

Mobil uygulama girişi sistem tarayıcısında başlatır. Gömülü görünüm parolayı görmez.
Dönüş adresi doğrulanmış bir `https` uygulama bağlantısı olmalıdır. Özel şemalı adresler kabul edilmez.
Kurucuya `app` seçeneğini verin. `links` her uygulama kimliğini kendi bağlantısıyla eşler.

```js
const auth = new Idpass(adapter, {returnTo:'https://app.example.com/auth/return', app:{
  id:'com.example.app',
  links:{'com.example.app':'https://app.example.com/auth/return'},
  openBrowser:url => Browser.open({url}),
  resume:url => location.assign(url),
}})
await auth.login()
// İşletim sistemi bağlantıyı uygulamaya iletince:
await auth.acceptReturn(gelenAdres)
```

`acceptReturn` yalnız bu uygulamanın bağlantısını ve bekleyen girişi kabul eder. Başka uygulamanın yolu, farklı durum değeri veya ikinci kullanım "Yanlış uygulama dönüşü" hatası verir. Kabul edilen adres `resume` ile uygulamanın web katmanına yüklenir. Kodun takası keycloak-js içinde PKCE ile yapılır.

## Yönetici için ikinci doğrulama

Keycloak yöneticiden parola ve doğrulama uygulaması kodu ister. Yönetici, `idpass-admin` rolü olan kullanıcıdır.
`keycloak.json` bu kuralı `idpass browser` giriş akışıyla kurar. Normal kullanıcının giriş yöntemi değişmez.
Yöneticinin uygulaması bağlı değilse Keycloak önce uygulamayı bağlatır. Bu ilk giriş uygulamayı açmaz.
Yönetici sonra yeniden giriş yapar. Keycloak bu girişte parolayı ve yeni bir kodu ister.
Hatalı kod girilirse Keycloak oturum açmaz.
İstemci de yönetici belirtecini ayrıca denetler. Belirteçteki `amr` değerinde `pwd` ve `otp` birlikte olmalıdır.
Biri eksikse istemci belirteci siler. Durum `rejected` olur ve sonraki giriş parolayı yeniden ister.
Rol adı farklıysa kurucuya `adminRole: 'rol-adi'` seçeneğini verin.

## Kurum kuralına bağlı ikinci doğrulama

Her kurum kendi giriş kuralını seçer. Örneğin "kurum-a" normal üyeden de kod ister. "kurum-b" yalnız parolayla girişe izin verir.
Kurum, kullanıcı kaydındaki `idp_tenant` alanıdır. Bu alanı yalnız yönetici değiştirebilir.

Sunucuda kuralı `IDPASS_SECOND_FACTOR_ORGANIZATIONS` değişkeni belirler. Değişken, ek doğrulama isteyen kurumları düzenli ifade olarak tutar. Örnek: `kurum-a|kurum-c`.
Keycloak bu değeri gerçek ayarı içe aktarırken okur. Değişken yoksa hiçbir kurum ek doğrulama istemez.
Kural geçerli kurumun üyesi parolayı girince Keycloak kod ister. Doğrulama uygulaması bağlı değilse Keycloak önce uygulamayı bağlatır. Bu ilk giriş uygulamayı açmaz.
Başka kurumun üyesi için mevcut akış sürer. Doğrulama uygulaması bağlı üyeden kod yine istenir. Yönetici kuralı her kurumda geçerlidir.

İstemciye aynı kuralı `organizationPolicies` seçeneğiyle verin:

```js
const auth = new Idpass(keycloak, {
  returnTo,
  organizationPolicies: {'kurum-a': {secondFactor: true}, 'kurum-b': {secondFactor: false}},
})
```

İstemci, doğrulanmış belirteçteki `idp_tenant` değerini bu kuralla eşleştirir. Kural kod istiyorsa `amr` değerinde `pwd` ve `otp` birlikte olmalıdır.
Biri eksikse istemci belirteci siler. Durum `rejected` olur. Bu kural yönetici şartını hiçbir zaman azaltmaz.

## Kurum için zorunlu yeniden giriş

Kurum, oturum yenilemelerle açık kalsa bile belirli bir doğrulama yaşını (`maxAge`, saniye) aşan kullanıcılardan yeniden kimlik doğrulaması isteyebilir.
İstemci politikasını `OrganizationPolicy` sınıfıyla veya `organizationPolicies` seçeneğiyle tanımlayın:

```js
import {Idpass, OrganizationPolicy} from '@atonota/idpass'

const auth = new Idpass(keycloak, {
  returnTo,
  providers: ['microsoft'],
  organizations: {microsoft: ['11111111-1111-4111-8111-111111111111']},
  organizationPolicies: new OrganizationPolicy({
    '11111111-1111-4111-8111-111111111111': {maxAge: 900},
  }),
})
```

1. İstemci doğrulama yaşını (`auth.maxAge()` / `view.maxAge()`) kurum politikasından okur ve giriş yönlendirmesinde sağlayıcıya `maxAge` (`max_age`) olarak iletir.
2. `keycloak.json` içindeki kurumsal OIDC sağlayıcı ayarı (`"passMaxAge": "true"`) bu azami yaşı dış kurumsal sağlayıcıya da aktarır.
3. Mevcut oturumun `auth_time` değeri azami yaşı aştığında yeniden doğrulama ekranı açılır; doğrulama taze iken gereksiz giriş ekranı gösterilmez.

Ekran kapanınca `page.close()` çağırın. Yükleme işlevi `{signal}` alır. `close()` bu sinyali iptal eder. Kapanan ekrana geç gelen sonuç gitmez.

## Tarayıcı eklentisinde giriş

Tarayıcı eklentisi girişi Keycloak yönlendirmesi ve PKCE (`S256`) ile başlatır. Eklenti parolayı hiç görmez.
`BrowserExtension` yalnız kayıtlı eklenti kimliğine ait dönüş yolunu seçer ve sonucu yalnız isteği başlatan eklenti bağlamına iletir.

```js
import {Idpass, BrowserExtension} from '@atonota/idpass'

const extension = new BrowserExtension({
  id: chrome.runtime.id,
  redirects: {
    [chrome.runtime.id]: `https://${chrome.runtime.id}.chromiumapp.org/auth/callback`,
  },
  launchWebAuthFlow: url => chrome.identity.launchWebAuthFlow({url, interactive: true}),
  resume: callbackUrl => adapter.acceptCallback(callbackUrl),
})
const auth = new Idpass(adapter, {extension})
const result = await extension.signIn({id: chrome.runtime.id})
```

Farklı veya kayıtsız eklenti kimliğinden gelen giriş, dönüş ve oturum sorguları reddedilir; oturum bilgisi paylaşılmaz.

## Uygulamaya göre logo

Giriş sayfası logoyu kayıtlı istemciden seçer. İstemcinin `idpass.brand` özniteliğine bir marka anahtarı yazın. Örneğin `"idpass.brand": "idpass"` yazın.
Logo dosyası yalnız temadan gelir. Anahtar `theme/login/theme.properties` içindeki `atBrandLogo.<anahtar>` satırından dosyayı bulur.
Yeni uygulama için SVG dosyasını `theme/login/resources/img/brands/` klasörüne koyun. Sonra `theme.properties` dosyasına bir satır ekleyin.
Anahtar tanımsızsa sayfa temel işareti gösterir. İstekteki ya da istemcideki logo adresi kullanılmaz. Bu yüzden dışarıdan logo eklenmez.

## Kuruma göre giriş yardımı

Giriş yardımı bağlantısı yalnız doğrulanmış kayıttan seçilir ve genel destek seçeneği her ekranda korunur.
Keycloak giriş temasında adresler `theme/login/theme.properties` içindeki `atLoginHelp.default` (genel destek) ve `atLoginHelp.<kurum>` satırlarında `https://` adresi olarak tanımlanır.
`theme/login/footer.ftl` kurum anahtarını yalnız sunucunun doğruladığı kurum kaydından (`organization.alias` veya kayıtlı istemcinin `idpass.organization` özniteliği) okur; istekten ya da kullanıcıdan gelen yardım adresi ekrana konmaz.
Arayüz katmanında `@atonota/idpass/login-help` (veya `@atonota/idpass`) yolundaki `LoginHelp` sınıfını `new Idpass(adapter, {returnTo, loginHelp, organization})` ile bağlayın ve `auth.loginHelp()` ya da `view.loginHelp()` ile okuyun.

## Kurtarma kodları

Kullanıcı giriş yaptıktan sonra `auth.recoveryCodes()` çağırın. Bu çağrı Keycloak'un kendi kurtarma kodu sayfasını açar.
Keycloak 12 kodu bu sayfada yalnız bir kez gösterir. Kodlar uygulamaya ve ekran durumuna gelmez.
Keycloak kodların yalnız özetini saklar.
`keycloak.json` içindeki `idpass browser` akışı girişte kurtarma kodunu da kabul eder.
Keycloak her girişte sıradaki kodu ister. Kod doğruysa Keycloak bu kodu girişte siler.
Aynı kodla ikinci giriş reddedilir.
Kullanıcı yeni kodlar üretip kaydederse Keycloak eski kodların hepsini iptal eder.
Kodları destek görevlisine göstermeyin. İstemcide kodları okuyan bir yol yoktur.

## Giriş geçmişi

Hesap sahibi kendi girişlerini görebilir. Bu iş sunucuda çalışır.
`@atonota/idpass/history` yolundan `LoginHistory` ve `loginHistoryHandler` alın.
Sunucu Keycloak olaylarını `view-events` yetkili hizmet hesabıyla okur.
Tarayıcı kişinin kendi erişim anahtarını `Authorization` başlığıyla gönderir.
Keycloak bu anahtarı doğrular ve hesap numarasını verir.
Sunucu yalnız bu hesabın `LOGIN` olaylarını döndürür. Adresteki `user` değeri dikkate alınmaz.
Her kayıtta yalnız zaman ve kısa cihaz adı bulunur. Örneğin "23 Aralık 2026 Çarşamba 14:05" ve "Chrome, Windows".
IP adresi, oturum numarası ve anahtar yanıtta yer almaz.

## Kurum yöneticisinin yetki süresi

Kurum yöneticisinin yetkisi belli bir anda biter.
Bitiş anı Keycloak kullanıcı kaydındaki `idpassOrgAdminUntil` alanında durur.
Bu alanı yalnız Keycloak yöneticisi görür ve değiştirir.
Değeri UTC saatiyle yazın. Örnek: `2026-12-31T17:00:00Z`.
`OrganizationConnections` her yönetim çağrısında bu alanı yeniden okur.
Süre dolunca sunucu 403 yanıtı verir. Yanıt "Yönetici yetkisinin süresi doldu" der.
Bu kural, süre dolmadan açılan eski oturum için de geçerlidir.
Alan yoksa ya da değeri bozuksa yöneticinin yetkisi yoktur.

## Kurum giriş geçmişi

Kurum denetçisi kendi kurumunun girişlerini görebilir. Bu iş de sunucuda çalışır.
Aynı yoldan `OrganizationLoginHistory` ve `organizationHistoryHandler` alın.
Denetçi hesabında `idpass-org-auditor` rolü bulunmalıdır.
Kurum, Keycloak kullanıcı kaydındaki `idp_tenant` değeridir.
Sunucu kurumu denetçinin kendi kaydından okur. Adresteki kurum değeri dikkate alınmaz.
Keycloak başarısız girişleri yalnız `LOGIN_ERROR` olayı açıksa kaydeder. Bu olay `keycloak.json` içinde açıktır.
Hizmet hesabı `view-events` ve `view-users` yetkisini kullanır.
Her kayıtta kurum, zaman, uygulama ve sonuç bulunur. Sonuç `success` ya da `failure` olur.
Kullanıcı adı, IP adresi, parola, doğrulama kodu ve oturum anahtarı yanıtta yer almaz.
Rolü olmayan hesap 403 yanıtı alır. Bu durumda sunucu olayları hiç okumaz.

## Kimlik yapılandırması değişimi kaydı

Kimlik yapılandırması değişiklikleri sunucuda `@atonota/idpass/config-audit` modülüyle kaydedilir.
Sunucuda `IdentityConfigManager` ve `identityConfigHandler`, istemcide ise Keycloak bağlantısından ayrılmış `IdentityConfigGateway` ve `IdentityConfigPanel` sınıflarını kullanın.

```js
import {KeycloakAdmin} from '@atonota/idpass/alerts'
import {
  IdentityConfigManager,
  MemoryConfigChangeLog,
  identityConfigHandler,
} from '@atonota/idpass/config-audit'

const keycloak = new KeycloakAdmin({url: 'http://localhost:8080', realm: 'idpass-local', token: hizmetAnahtariAl})
const store = new MemoryConfigChangeLog()
const manager = new IdentityConfigManager({keycloak, store, authorize: uygulamaYetkisi})
const handler = identityConfigHandler(manager)
```

- Yönetici girişi Keycloak yönlendirmesi ve ikinci doğrulama (`idpass-admin`) ile yapılır; arayüz kitaplığı parola almaz.
- Sunucu, giriş doğrulamasını (`401`) ve yönetici/uygulama yetkisini (`403`) ayrı denetler.
- Her değişiklik kaydı işlemi yapan yöneticiyi sağlayıcı adresi (`issuer`) ve kalıcı kullanıcı numarasıyla (`subject`) eşleştirir.
- Oturum süreleri (`ssoSessionIdleTimeout` gibi) ve diğer açık ayarlar için önceki (`previous`) ve yeni (`next`) değerler izlenebilir biçimde özetlenir.
- Sağlayıcı sırları (`config.clientSecret`, `config.signingCertificate` gibi) değiştiğinde değişiklik olayı kaydedilir ancak eski ve yeni gizli değerler `[redacted]` olarak maskelenir; gizli değerler geçmişe, yanıta veya ekran durumuna girmez.
- `keycloak.json` içinde `adminEventsEnabled` açık, ham gösterimleri tutan `adminEventsDetailsEnabled` ise kapalıdır.

### Giriş kayıtlarının saklama süresi

Giriş kayıtları 25 ay saklanır. Proje sahibi bu kararı 26 Aralık 2026 Cumartesi günü verdi.
`eventsExpiration` değeri 65836800 saniyedir. Bu süre 762 gündür ve en uzun 25 takvim ayını kapsar.
Yönetim olaylarının süresi `attributes.adminEventsExpiration` ayarındadır. Bu süre giriş kayıtlarının süresini aşamaz.
Ayar ekranı yalnız 65836800 değerini kabul eder. Başka değer `400` yanıtı alır.

Realm dosyasını şu komutla denetleyin:

```sh
node config-audit.mjs keycloak.json
```

Kural bozulursa komut her sorunu yazar ve 1 koduyla çıkar.
Aynı denetim kodda `LoginEventRetentionAudit.check(realm)` ile çalışır.
Komut şu durumlarda hata verir:

1. Giriş kayıtları kapalıysa.
2. Süre 25 aydan kısa ya da uzunsa.
3. `LOGIN` ya da `LOGIN_ERROR` olayı kaydedilmiyorsa.
4. Yönetim olaylarının süresi yoksa ya da daha uzunsa.
5. Yönetim olayları ham ayrıntı saklıyorsa.
6. Listede olmayan bir hesap, rol ya da grup kayıtları okuyabiliyorsa.

Kayıtları yalnız `service-account-idpass-alerts` ve `service-account-idpass-config-admin` hesapları okur.

## Tanınan cihazı unutma

Keycloak, açık oturumu olan tarayıcıyı tanır. Bu tarayıcı yeniden girişte parola sormaz.
Cihaz ekranı için `@atonota/idpass/devices` yolundaki iki sınıfı kullanın.
`new RecognizedDevices(auth, new KeycloakDevices(adapter))` ile ekranı kurun.
`await devices.load()` yalnız giriş yapan hesabın cihazlarını getirir.
`await devices.forget(cihazNo)` o cihazın Keycloak oturumlarını kapatır.
Sonra o cihazda girişte Keycloak yeniden parola ister. Diğer cihazların kaydı korunur.
Kullandığınız cihaz için `forget` çağrısı `CURRENT_DEVICE` hatası verir. Bu cihazda çıkış yapın.
Ekran durumunda oturum numarası ve erişim anahtarı bulunmaz.

## Doğrulama cihazını değiştirme

Kullanıcı doğrulama uygulamasını yeni bir telefona taşıyabilir.

1. Kullanıcı giriş yapar.
2. Uygulama eski bağın numarasını Keycloak hesap hizmetinden alır.
3. Uygulama `auth.changeAuthenticator(eskiNumara)` çağrısını yapar.
4. Keycloak kendi kurulum sayfasını açar. Kullanıcı yeni cihazdan gelen kodu girer.
5. Dönüşte uygulama `auth.completeAuthenticatorChange()` çağrısını yapar.

Keycloak yeni cihazı önce doğrular. Kod doğruysa istemci eski bağı Keycloak hesap hizmetinden siler. Bu durumda çağrı `replaced` döner.
Kod yanlışsa ya da kullanıcı vazgeçerse eski bağ kalır. Bu durumda çağrı `kept` döner.
Değişiklik başlamadıysa çağrı `none` döner.
İstemci yalnız eski bağın numarasını oturum deposunda tutar. Gizli anahtar, kod ve oturum anahtarı bu depoya yazılmaz.
## Kurtarma kodlarını yenileme

Üye giriş yaptıktan sonra `auth.regenerateRecoveryCodes()` çağırın.
Bu çağrı Keycloak'un kurtarma kodu sayfasını açar.
Keycloak önce üyeden yeniden kimlik doğrulaması ister.
Sonra Keycloak yeni bir kod grubu üretir.
Üye yeni grubu kaydedince Keycloak eski grubu iptal eder.
Eski gruptaki kullanılmamış kodlar artık çalışmaz.
Yeni gruptaki her kod yalnız bir kez çalışır.
Üye "İptal" düğmesine basarsa eski grup geçerli kalır.
Dönüşte `auth.lastAction` değeri sonucu gösterir.
Örneğin `{action: 'CONFIGURE_RECOVERY_AUTHN_CODES', status: 'success'}` döner.
Kodlar uygulamaya ve ekran durumuna gelmez.
Yerel imaj `recovery-codes` özelliğini açık başlatır.
## Kayıp geçiş anahtarını kaldırma

Kullanıcı bir geçiş anahtarını kaybederse anahtarı Keycloak hesabından kaldırabilir.

1. Kullanıcı giriş yapmış olmalıdır.
2. `await auth.removePasskey(anahtarNumarası)` çağırın. İstemci kullanıcıyı Keycloak'a gönderir.
3. Keycloak kullanıcıdan yeniden giriş ister. Eski oturum silme için yetmez.
4. Dönüşte `await auth.completePasskeyRemoval({confirm})` çağırın. Onay işlevi kullanıcıya hesabı ve anahtar numarasını göstersin. Kullanıcı silmeyi onaylarsa true döndürsün. Onay yoksa istemci anahtarı korur.
5. Kullanıcı onay verirse Keycloak kendi silme ekranını açar.
6. Keycloak dönüşünde tekrar `await auth.completePasskeyRemoval()` çağırın. İstemci hesaptaki anahtarları yeniden okur.

Dönüş değeri şunlardan biridir:

- Keycloak onayı bekleniyorsa değer `pending` olur. Uygulama dönüşü beklemelidir.
- Seçilen anahtar silinince değer `removed` olur. Bu anahtarla artık giriş yapılamaz.
- Giriş yenilenmediyse veya kullanıcı vazgeçtiyse değer `kept` olur.
- Anahtar tek giriş yoluysa değer `last` olur. Anahtar silinmez.
- Bekleyen silme isteği yoksa değer `none` olur.

Keycloak yalnız seçilen anahtarı siler. Parola ya da başka bir geçiş anahtarı kalmalıdır. Tek giriş yolu varsa `removePasskey` "Son giriş yolu silinemez" hatası verir. Oturum açık kalır. Bekleyen istek hesap, istemci, anahtar, zaman ve onay adımını saklar. Oturum anahtarı saklanmaz.

## Hazır sunucuya giriş

Birden çok Keycloak sunucusu varsa `ReadyServers` kullanın.
Sınıf her giriş isteğinden önce `/health/ready` adresini sorar.
Yalnız `UP` yanıtı veren sunucu isteği alır.
Hazır sunucular sırayla istek alır.
Hazır sunucu yoksa giriş başlamaz.

```js
import {Idpass} from '@atonota/idpass'
import {ReadyServers} from '@atonota/idpass/servers'

const servers = new ReadyServers([
  {url: 'https://kc-1.example.com', health: 'https://kc-1.example.com:9000/health/ready'},
  {url: 'https://kc-2.example.com', health: 'https://kc-2.example.com:9000/health/ready'},
])
const auth = new Idpass(keycloak, {returnTo: 'https://app.example.com/', servers})
```

## İki Keycloak sunucusunu birlikte çalıştırma

`cluster.mjs` bu bilgisayarda iki Keycloak sunucusu açar. İki sunucu aynı sürümü kullanır.
Bu sürüm `Dockerfile` dosyasındaki sürümdür. Sunucular yalnız deneme için açılan ayrı bir ağa bağlanır.
Deneme için şu komutu çalıştırın:

```sh
npm run trial:cluster
```

1. Komut deneme ağını ve ortak veritabanını açar.
2. Komut iki sunucuyu aynı küme adıyla başlatır.
3. Komut her sunucunun kayıtlarından küme üyelerini okur.
4. İki sunucu aynı iki üyeyi görürse sonuç başarılı olur.
5. Komut en sonda açtığı kapları ve ağı siler.

Küme adları farklıysa iki ayrı küme oluşur. Bu durum başarılı sayılmaz.
Veritabanı parolası her denemede yeniden üretilir. Parola komut satırına ve kayıtlara yazılmaz.
Komut yalnız yerel Docker ile çalışır. Canlı sunucu ayarlarını değiştirmez.
## Sunucu kaybında oturumu sınama

`failover.mjs` iki Keycloak sunucusunu aynı yerel kümeye bağlar. İki sunucu tek veritabanını kullanır.
İki sunucu aynı genel adresi kullanır. Bu düzen bir yük dengeleyicinin arkasındaki kümeye benzer.

Önce imajı bu depodaki `Dockerfile` ile kurun. Sonra denemeyi çalıştırın:

```sh
docker build -t idpass-keycloak:trial .
npm run trial:failover
```

1. Deneme yalnız bu iş için ayrı bir ağ ve veritabanı açar.
2. Deneme bir deneme kullanıcısı açar. Parola yalnız bellekte durur.
3. Deneme ilk sunucuda tek oturum açar. Bu sunucu sonuçta `home` olarak yazılır.
4. Deneme yalnız bu sunucuyu durdurur.
5. Aynı tarayıcı korunan sayfayı öteki sunucuda yeniden açar. Sayfa parola sormadan açılmalıdır.
6. Oturum bilgisi taşımayan yeni bir tarayıcı aynı sayfayı açar. Bu tarayıcıdan giriş istenmelidir.
7. Deneme en sonda açtığı kapları ve ağı siler.

Sonuçta yalnız sunucu adları ve durumlar yazılır. Parola, çerez ve anahtar yazılmaz.
Komut yalnız yerel Docker ile çalışır. Canlı sunucuya bağlanmaz.
## Giriş hizmetini yedekten sınama

`restore.mjs` bir realm yedeğini ayrı bir deneme sunucusunda geri yükler. Sonra örnek bir hesapla giriş yapar.
Yedek dosyası değişmez. Canlı kullanıcılar ve üretim ayarları değişmez.

Yalnız deneme verilerini kullanın. Gerçek hesapları ve parolaları kopyalamayın.
Deneme ağı dışarıya kapalıdır. Sunucu yalnız yerel bağlantı kabul eder.
Önce imajı kurun. Sonra yedek dosyasının yolunu verin.

```sh
docker build -t idpass-keycloak:trial .
npm run trial:restore -- yedek.json
```

Yol verilmezse komut `keycloak.json` dosyasını yedek olarak kullanır.

1. Komut yedeği okur. Giriş istemcisi ve her sağlayıcının ayarları yedekte olmalıdır.
2. Örneğin Google için `clientId` ve `clientSecret` gerekir.
3. Bir ayar eksikse sonuç `backup-incomplete` olur. Bu durumda sunucu hiç açılmaz.
4. Komut yedeğin bir kopyasını geçici klasöre yazar. Kopyaya parolasız bir örnek hesap ekler.
5. Komut yalnız bu iş için bir ağ ve bir sunucu açar. Sunucu yalnız bu bilgisayardan erişilir.
6. Komut kopyayı sunucuya aktarır ve geçici klasörü siler.
7. Komut sunucudaki istemcileri ve sağlayıcıları yedekle karşılaştırır.
8. Sunucuda bir parça eksikse sonuç `restore-incomplete` olur.
9. Komut örnek hesaba yeni bir parola verir. Parola yalnız bellekte durur.
10. Örnek hesap Keycloak formuyla giriş yapar. Kullanıcı numarası yedektekiyle aynı olmalıdır.
11. Komut en sonda açtığı sunucuyu ve ağı siler.

Sonuçta yalnız realm adı, sunucu adı, sağlayıcı adları ve durumlar yazılır. Parola, çerez ve anahtar yazılmaz.

### Şifreli yedeği geri yükleme

Komut şifreli yedeği de açar. Yedek, Keycloak realm dışa aktarımının AES-256-GCM ile şifrelenmiş hâlidir.
Şifreli yedeği `sealBackup` işlevi üretir. Anahtar 32 bayttır ve yedek dosyasına yazılmaz.
Anahtar verirseniz komut yalnız şifreli yedeği kabul eder.
Anahtar dosyasının yolunu `IDPASS_BACKUP_KEY_FILE` değişkenine verin.

```sh
IDPASS_BACKUP_KEY_FILE=deneme.key npm run trial:restore -- yedek.idpass
```

1. Anahtar yanlışsa ya da dosya bozulmuşsa sonuç `backup-unreadable` olur. Bu durumda sunucu açılmaz.
2. Komut yedeği yalnız bellekte açar. Açık kopya yalnız deneme sunucusuna aktarılırken diskte kısa süre durur.
3. Komut her kişinin geri gelip gelmediğini denetler. Hizmet hesapları bu denetime girmez.
4. Kişinin grupları yedektekiyle aynı olmalıdır. Kişi fazladan bir grup kazanırsa sonuç `restore-incomplete` olur.
5. Yedekte kapalı olan hesap sunucuda da kapalı kalmalıdır. Hesap açılırsa sonuç `restore-incomplete` olur.
6. Komut kapalı hesaba yeni bir parola verir ve giriş dener. Giriş olursa sonuç `revoked-reopened` olur.
7. Sonuç `members` alanında kişi sayısını yazar. `revoked` alanında denenen kapalı hesap sayısını yazar.
8. Sonuç `durationMs` alanında geri yükleme süresini milisaniye olarak yazar.

Giriş sunucusu hata verirse komut `revoked-unverified` sonucunu döndürür.
Bu durumda hesap kontrolü başarısız sayılır.

Kişiler sonuçta yedekteki sırasıyla anılır. Örneğin `users.5.enabled` yazılır. Kullanıcı adı yazılmaz.

## Kesintisiz sürüm geçişini sınama

`upgrade.mjs` iki Keycloak sunucusunda tek tek sürüm geçişi yapar ve yeni girişlerin kesilmediğini sınar.
Her deneme kendi yalıtılmış `id-129` ağında, veritabanında ve kaplarında çalışır. Canlı kullanıcılar ve üretim ayarları değişmez.

Önce uyumlu imajları yerel olarak kurun. Sonra denemeyi çalıştırın:

```sh
npm run trial:upgrade -- idpass-keycloak:26.8.1 idpass-keycloak:26.8.2 id-129-uyumlu
```

1. `ReadyServers.drain` yükseltilecek ilk sunucuyu canlı giriş trafiğinden ayırır; yeni `Idpass` girişleri ikinci sunucudan sürer.
2. Komut önce yalnız ilk sunucuyu hedef imaja yükseltir.
3. `CompatibilityProbe` yükseltilen ilk sunucunun uygunluğunu `/health/ready`, OIDC keşif yanıtı, `Idpass` yönlendirmeli deneme girişi ve sürümler arası oturum sürekliliği isteğiyle ölçer.
4. İlk sunucu uyumluysa `ReadyServers.release` ile trafiğe alınır; ardından ikinci sunucu aynı adımlarla yükseltilir ve yeni girişler kesilmez.
5. İlk sunucu uyumsuzsa geçiş hemen durur, ilk sunucu canlı giriş trafiğine açılmaz ve diğer sunucu yükseltilmez.
6. Komut en sonda yalnız kendi açtığı kapları ve iç ağı siler.

Sonuçta yalnız sunucu adları, sürüm etiketleri ve giriş sayıları yazılır. Parola, doğrulama kodu, çerez, oturum anahtarı ve kullanıcı numarası yazılmaz.
## Yeni kurulumu gerçek sunucularla sınama

`install-trial.mjs` yeni bir kurulumu gerçek sunucularda dener.
Deneme Frappe 16 ve idpass Keycloak sunucusunu kurar. Sunucular iç Docker ağında çalışır.
Deneme canlı sunucuya bağlanmaz. Gerçek müşteri verisi kullanmaz.

Önce Keycloak imajını bu depodaki `Dockerfile` ile kurun. Sonra denemeyi çalıştırın:

```sh
docker build -t idpass-keycloak:trial .
node install-trial.mjs idpass-keycloak:trial
```

Bilgisayarda `frappe/erpnext:v16.55.0`, `mariadb:11.8`, `redis:7.4-alpine` ve `axllent/mailpit:v1.34.0` imajları bulunmalıdır.
Komut Authlib 1.10.0 ve joserfc 1.8.0 paketlerini PyPI'dan indirir. Paket özeti uyuşmazsa deneme durur.

1. Komut iç ağı, veritabanını, Redis'i, posta kutusunu, Frappe sitesini ve Keycloak'u açar.
2. Komut yalnız bu deneme için bir sertifika üretir. İki sunucu HTTPS ile konuşur.
3. Frappe sitesine `idpass_cloud` uygulaması ve `sdk/frappe/login.py` kurulur.
4. Keycloak'ta Frappe için açık bir istemci açılır.
5. Tek kullanımlık bir müşteri Frappe girişinden Keycloak kayıt formuna gider ve kayıt olur.
6. Müşteri e-postadaki bağlantıyı açar. Sonra Keycloak formunda parolasını belirler.
7. Frappe'de bağlı olmayan hesap reddedilir. Bu durumda oturum açılmaz.
8. Komut müşteriyi Frappe kullanıcısına bağlar. Müşteri parola sorulmadan Frappe'ye oturumla döner.
9. Komut en sonda açtığı kapları ve ağı siler.

Rapor iki sunucunun sürümünü ve her adımın sonucunu yazar. Rapor her adımda beklenen ve gözlenen sonucu gösterir.
Bir sunucu açılmazsa sonuç `GEÇMEDİ` olur. Komut bu durumda 1 koduyla çıkar.
Raporda parola, doğrulama kodu, çerez ve kullanıcı numarası bulunmaz.

Testte bu deneme yalnız `IDPASS_P279_SERVERS=1` değişkeniyle çalışır. Değişken yoksa test atlanır. Atlanan test geçmiş sayılmaz.

## Giriş süresinin ölçülmesi

İstemci her girişin süresini ölçebilir. Süre girişin başlamasıyla uygulamaya dönüş arasındadır.

1. `const timings = new LoginTimings({target: 500})` ile bir kayıt açın. Hedef süre milisaniyedir.
2. Kaydı istemciye `timings` seçeneğiyle verin.
3. Bekleme sınırını `loginTimeout` seçeneğiyle milisaniye olarak verin.
4. Raporu `timings.report()` ile alın.

Her giriş üç sonuçtan birini alır: `success`, `failure` ya da `timeout`. Keycloak sınırdan sonra yanıt verirse sonuç `timeout` olur. Bu durumda istemci oturum açmaz. Geç gelen oturum anahtarını da siler. Kullanıcı "Giriş hizmeti şu anda yanıt vermiyor" uyarısını görür.

Kullanıcı Keycloak sayfasına gidip dönerse süre yine ölçülür. Başlangıç zamanı giderken saklama alanına yazılır. Dönüşte bu zaman okunur ve silinir. Kayıt yalnız sonucu ve süreyi tutar. Hesap, adres ve oturum anahtarı kayda girmez.

Rapordaki `withinTarget` değeri hedef sürede biten başarılı girişlerin sayısıdır. `targetRate` değeri bu sayının bütün girişlere oranıdır. Örneğin yüz girişin doksan beşi hedefte biterse oran 0.95 olur. Yük denemesini yalnız yerel ortamda yapın. Canlı hizmete yük göndermeyin.

## Başarısız oturum yenileme oranı

İstemci oturum yenileme isteklerini sayabilir. Başarılı ve başarısız istekler ayrı sayılır.

1. `const rate = new RefreshRate()` ile bir kayıt açın.
2. Kaydı istemciye `refreshRate` seçeneğiyle verin.
3. Raporu `rate.report({from, to})` ile alın. İki değer de milisaniye cinsinden zamandır.

Rapor yalnız `from` ile `to` arasındaki istekleri sayar. `to` anı aralığa girmez. `refresh()` ve `authorize()` çağrılarının Keycloak'a giden istekleri sayılır. Keycloak'a gitmeyen reddedilmiş çağrı sayılmaz.

Rapordaki `failureRate` değeri başarısız isteklerin bütün isteklere oranıdır. Örneğin on istekte bir hata varsa oran 0.1 olur. Aralıkta hiç istek yoksa `measured` değeri `false` olur. Bu durumda `failureRate` ve `successRate` değerleri `null` olur. Rapor sahte yüzde yüz başarı göstermez.

Kayıt yalnız sonucu ve zamanı tutar. Hesap, adres ve oturum anahtarı kayda girmez. Eski kayıtlar varsayılan olarak bir gün sonra silinir. Bu süreyi `retention` seçeneğiyle milisaniye olarak değiştirebilirsiniz.

## Kullanıcı profili adı güncelleme

`UserProfile` arayüz modelini `KeycloakAccountGateway` üzerinden Keycloak Hesap API'sinden (`/realms/<alan>/account`) ayırır.
`auth.allowedProfileFields` yalnız izinli hesap alanlarını (`firstName`, `lastName`, `displayName`, `email`), `auth.editableProfileFields` ise düzenlenebilir ad alanlarını (`firstName`, `lastName`, `displayName`) sunar.
`await auth.loadProfile()` ve `await auth.updateProfile({displayName: 'Yeni Ad'})` (veya `{firstName, lastName}`) çağrıları oturumu `authorize()` ile doğrular, izin dışı alanları (`role`, `roles`, `password` vb.) reddeder ve ad değişikliğini sağlayıcıdan yeniden okuyarak doğrular. Oturum kapanınca `auth.profile` temizlenir.

## Giriş sınırı her uygulama için ayrıdır

İstemci giriş başlangıçlarını uygulamaya göre sayar. Her Keycloak istemcisinin kendi sayacı vardır.

1. Sınırı `loginLimit: {max, windowSeconds}` seçeneğiyle verin.
2. Örneğin `{max: 10, windowSeconds: 60}` bir dakikada 10 giriş demektir.
3. İsterseniz `new LoginLimit(...)` ile tek bir sayaç açın. Bu sayacı birden çok istemciye verin.

Bir uygulamanın sınırı dolunca öteki uygulamanın girişi sürer. Sınırı dolan uygulama Keycloak sayfasını açmaz. Durum `throttled` olur.

İstemci bekleme bilgisini iki yerde verir. Durumdaki `retryAfter` bekleme süresidir ve saniye cinsindendir. `retryAt` girişin yeniden açılacağı andır. Reddedilen sözün hatasında da `retryAfter` bulunur. Süre bitince durum `guest` olur.

Sayaç yalnız zaman bilgisini tarayıcı deposunda tutar. Hesap, parola ve oturum anahtarı sayaca girmez. Bu sayaç tarayıcıdaki bir sınırdır. Sunucu tarafı sınır için ayrı Keycloak ayarı gerekir.
## E-posta kuyruğu

Keycloak postayı doğrudan posta sunucusuna gönderir. Posta sunucusu kapalıysa ileti bekler.
Bekleyen iletideki bağlantının süresi dolabilir. `MailRelay` bu iletiyi kişiye göndermez.

1. Aktarıcıyı Keycloak ile aynı makinede çalıştırın.
2. Keycloak ayarında `smtpServer.host` değerine `127.0.0.1` yazın.
3. Aktarıcıya gerçek posta sunucusunu `SmtpMailer` ile verin.

```js
import {SmtpMailer} from '@atonota/idpass/alerts'
import {MailQueue, MailRelay} from '@atonota/idpass/mailqueue'
const transport = new SmtpMailer({host:'posta.ornek.test', port:465, secure:true, from:'no-reply@ornek.test'})
const relay = new MailRelay({queue: new MailQueue({transport})})
await relay.listen(1025)
```

Aktarıcı yalnız yerel bağlantıları kabul eder. Yalnız güvenilir işlemlerle aynı ağ alanını paylaşın.
Her iletide tek alıcı bulunur. Kuyruk en çok 100 ileti ve 8 MiB tutar.
Kuyruk dolunca aktarıcı 452 yanıtı verir. Gönderen daha sonra tekrar deneyebilir.
Aktarıcı her gönderimden önce bağlantının bitiş zamanını denetler.
Bağlantısız sayısal kodlar bu denetimin dışındadır.
Süre Keycloak bağlantısındaki `key` değerinin `exp` alanından gelir.
Süre dolmadıysa ileti olduğu gibi gider. Örneğin 15 dakikalık bağlantı 10 dakika bekleyince yine gider.
Süre dolduysa ileti kuyruktan silinir ve gönderilmez.
Süresi okunamayan bağlantı da gönderilmez. Bağlantısız iletiler her zaman gider.
Gönderim başarısız olursa ileti kuyrukta kalır. Aktarıcı 60 saniye sonra yeniden dener.
Aktarıcı ileti gövdesini, bağlantıyı ve anahtarı kayda yazmaz.
Keycloak bağlantı açılınca süreyi yine kendisi denetler.
`MailQueue` iletileri bellekte tutar. Aktarıcı yeniden başlarsa bekleyen iletiler silinir.

## Başka panelden kurum yönetimi

Bir müşteri kendi yönetim panelinden idpass kurumunu yönetebilir. Panelin sunucusu bu sırada kişinin kısa ömürlü erişim belirtecini gönderir. Belirteç tarayıcıya verilmez.

Bu yol başlangıçta kapalıdır. Açmak için idpass sitesinin ayarına şunu ekleyin:

```json
"idpass_panel_access": {
  "issuer": "https://<giriş adresi>/realms/<realm>",
  "audience": "identity-console",
  "clients": ["<panel sunucusunun Keycloak istemcisi>"]
}
```

Üç alan da zorunludur. Ayar eksik ya da bozuksa idpass her belirteci reddeder.

idpass her istekte şunları denetler:

- Belirtecin imzası, süresi, hedefi ve istemcisi doğru olmalıdır.
- Kişinin idpass hesabı olmalıdır ve hesap açık olmalıdır.
- Kişi istenen kurumun üyesi olmalıdır. Başka kurumun bilgisi verilmez.

Yol yalnız dokuz işlemde çalışır. Kişi kurumlarını, uygulamalarını, davetlerini ve kullanımını görür. Kurum ve uygulama açar, dönüş adresi ekler, ekip üyesi davet eder. Ödeme, paket, gizli anahtar ve kapatma işlemleri bu yolla yapılamaz. Tam liste `control/idpass_cloud/panel_access.py` dosyasındaki `PATHS` alanındadır.

Keycloak kısa süre yanıt vermezse idpass, bildiği anahtarı en çok 1 saat daha kullanır. Anahtarı bilmiyorsa 503 yanıtı verir. Paneliniz bu yanıtta isteği sonra yeniden dener.

İmza anahtarı çalındıysa şu sırayı izleyin:

1. `idpass_panel_access` ayarını silin. Yol en geç 1 dakika içinde kapanır.
2. Keycloak'ta çalınan anahtarı kapatın ve yeni anahtar açın.
3. Çalınan anahtarın Keycloak'ın anahtar listesinden çıktığını denetleyin.
4. idpass süreçlerini yeniden başlatın. Bellekteki eski anahtarlar silinir.
5. `idpass_panel_access` ayarını geri yazın.

Yalnız yeniden başlatmak yetmez. Anahtar Keycloak'ın listesinde kalırsa idpass onu yeniden okur.

Hesabı olmayan kişi 403 yanıtı alır. Yanıtta `idpass_error: "account_missing"` yazar. Kişi önce idpass sitesine bir kez girmelidir.

## Ekip davetini kabul etme

Kurum sahibi bir geliştiriciyi tek bir uygulamaya davet eder. idpass geliştiriciye bir e-posta gönderir. E-posta, sitenin `/invitations` adresini taşır. Eski `/idpass-invitations` adresi yeni adrese yönlenir.

Sayfa ve e-posta Türkçe ve İngilizcedir. Sayfanın metinleri `control/idpass_cloud/invitation_texts.py` dosyasındadır. E-posta iki dili birlikte taşır. Sayfa dili şu sırayla seçer:

1. Adresteki `_lang` alanı. Yalnız `tr` ve `en` geçerlidir.
2. Kişinin kayıtlı dil ayarı.
3. Tarayıcının ilk dil tercihi.

Kayıtlı ya da tercih edilen dil Türkçe değilse sayfa İngilizce açılır. Hiçbiri bilinmiyorsa sayfa Türkçe açılır.

1. Geliştirici e-postadaki düğmeye basar ve davet edilen e-posta adresiyle giriş yapar. Hesabı yoksa aynı adresle hesap açar.
2. Geliştirici kendi davetlerini görür ve istediği daveti kabul eder.
3. Kabulden sonra aynı sayfada uygulamanın dönüş adreslerini görür ve yeni adres ekler.

E-posta kaybolursa kurum sahibi aynı kişiyi yeniden davet eder. Yeni e-posta, son e-postadan en az 10 dakika sonra gider. Son e-posta gidemediyse yenisi hemen sıraya girer. Kurum sahibi `/invitations` adresini kendisi de iletebilir. Bir kişi 24 saatte en çok 50 davet e-postası gönderebilir. Gidemeyen e-postalar da bu sayıya girer. Bir kişiye 24 saatte en çok 10 davet e-postası gider. Gidemeyen e-postalar bu sayıya girmez. Gidemeyenlerle birlikte sınır 30 olur. Kurum ya da uygulama adında web adresi varsa e-posta bu adı yazmaz. “Ltd.Şti.” gibi kısaltmalar web adresi sayılmaz. E-posta noktadan sonra boşluk bırakır. Kapalı uygulamaya davet gönderilmez.

E-postanın gitmesi için sitede şu ayarlar gerekir:

1. `host_name` ayarına sitenin tam adresini yazın. Adres `https://` ile başlamalıdır.
2. Siteye varsayılan bir giden e-posta hesabı ekleyin.
3. Zamanlanmış işleri açık tutun. E-postayı sıradan bu işler gönderir.
4. Giriş ayarında yeni hesap açmaya izin verin.
5. Giriş hizmetinde e-posta doğrulamasını açık tutun. Yoksa başkası bu adresle hesap açabilir.
6. Sitede `mute_emails` ayarını kapalı tutun. Bu ayar açıksa e-posta sırada kalır.

İlk iki ayardan biri eksikse davet isteği 503 yanıtı alır. idpass bu durumda yeni daveti de kaydetmez. Daha önce kaydedilen davet geçerli kalır.

Davet isteği reddedilirse yanıtta `idpass_error` alanı nedeni yazar:

| `idpass_error` | Yanıt | Neden |
| --- | --- | --- |
| `invitation_mail_failed` | 503 | E-posta gönderilemedi. |
| `invitation_sender_limit` | 429 | Davet eden kişinin günlük sınırı doldu. |
| `invitation_person_limit` | 429 | Davet edilen kişinin günlük sınırı doldu. |
| `invitation_mail_refused` | 417 | Kişi bu sitenin e-postalarını almıyor. |
| `application_disabled` | 417 | Uygulama kapalı. |

Başarılı yanıttaki `email_queued` alanı yeni e-posta sıraya girince `true` olur. Son 10 dakikada bir e-posta hazırlandıysa `false` olur. O e-posta gitmiş ya da hâlâ sırada olabilir. Davet listesindeki `email_failed` alanı, son e-posta gidemediyse `true` olur.

Kişi yalnız kendi davetini görür ve kabul eder. Kabul edilen yetki yalnız o uygulamanın bağlantısı içindir. Kapalı uygulamada davet kabul edilmez ve adres eklenmez. Geliştirici uygulamanın ortamını, aboneliğini ve ödemesini değiştiremez.

idpass yeni adresi önce giriş hizmetine gönderir. Giriş hizmeti adresi alırsa idpass adresi kaydeder. Bu yüzden listedeki yeni adres girişte hemen çalışır. Davet sayfası, `/idpass-app-settings` sayfası ve müşterinin paneli aynı yolu kullanır.

Giriş hizmeti yanıt vermezse idpass adresi kaydetmez ve 503 yanıtı verir. Kişi aynı adresi yeniden ekler.

Bu sürümden önce kaydedilmiş bir adres girişte çalışmayabilir. Bu durumda aynı adresi davet sayfasından ya da ayar sayfasından yeniden ekleyin.
