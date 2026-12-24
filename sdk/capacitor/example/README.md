# idpass Capacitor örneği

Bu küçük uygulama `sdk/capacitor/login.mjs` paketini kullanır.

Giriş sayfası telefonun kendi tarayıcısında açılır. Kişi girişi orada yapar. Sonra telefon uygulamayı bir uygulama bağlantısıyla geri açar.

Uygulama bağlantısı, uygulamayı açan doğrulanmış bir `https` adresidir. iPhone bunu "Universal Link" diye adlandırır. Android bunu "App Link" diye adlandırır.

## Gerekenler

- Node 24 ve npm.
- Bir Keycloak alanı ve bu alanda açık (public) bir istemci.
- Sizin alan adınızda bir uygulama bağlantısı adresi.
- iPhone için Xcode. Android için Android Studio.

## Kurulum

1. Bu klasörde `npm install` komutunu çalıştırın.
2. `.env.example` dosyasını `.env` adıyla kopyalayın.
3. `.env` dosyasına kendi Keycloak adresinizi, istemci adınızı ve uygulama bağlantınızı yazın.
4. `npm run build` komutunu çalıştırın.
5. `npx cap add ios` ve `npx cap add android` komutlarını çalıştırın.
6. `npx cap sync` komutunu çalıştırın.

## Keycloak ayarı

1. İstemciyi açık (public) istemci yapın.
2. "Standard flow" seçeneğini açın.
3. PKCE yöntemini `S256` yapın.
4. "Valid redirect URIs" alanına yalnız uygulama bağlantınızı yazın. Örneğin `https://uygulama.example.test/idpass/callback` yazın.

Joker karakter kullanmayın. Joker karakter başka adreslerin de kabul edilmesine yol açar.

## Uygulama bağlantısı ayarı

Telefonun bağlantıyı yalnız bu uygulamaya vermesi gerekir. Bunun için alan adınızda iki doğrulama dosyası yayımlayın.

- iPhone için `/.well-known/apple-app-site-association` dosyasını yayımlayın. Xcode'da "Associated Domains" yeteneğine `applinks:alan-adiniz` satırını ekleyin.
- Android için `/.well-known/assetlinks.json` dosyasını yayımlayın. `AndroidManifest.xml` içinde bağlantının `intent-filter` kaydına `android:autoVerify="true"` yazın.

Bu dosyaların içeriği uygulamanızın imza bilgisine bağlıdır. Bu yüzden örnekte hazır dosya yoktur.

## Uygulamanın davranışı

- Kişi giriş yaparken uygulama arka plana geçer. Uygulama bağlantısı gelince uygulama girişi tamamlar.
- Uygulama yalnız kendi bağlantısını kabul eder. Başka uygulamanın bağlantısı oturum açmaz.
- Telefon, giriş sırasında uygulamayı kapatmış olabilir. Bu durumda uygulama "Yeniden giriş yapın" der. Eski bağlantı kullanılmaz.
- Oturum süresi arka planda dolarsa uygulama dönüşte bunu gösterir.
- Erişim anahtarı ekrana ve depolamaya yazılmaz.

## Testler

Depo kökünde `node --test tests/id-p310-example.test.mjs` komutunu çalıştırın.

Bu testler telefonu taklit eder. Gerçek telefon denemesinin yerine geçmez.

Temiz kurulum denemesi için komutun önüne `IDPASS_P310_TEMIZ=1` yazın. Bu deneme npm deposuna bağlanır.
