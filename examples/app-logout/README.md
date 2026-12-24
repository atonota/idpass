# Tek uygulamadan çıkış örneği

Bu örnekte iki ayrı uygulama vardır: A ve B.
İki uygulama aynı Keycloak girişini kullanır.
Kullanıcı yalnız A uygulamasından çıkabilir.
Bu durumda B uygulaması açık kalır.
A uygulaması yeniden parola ister.
Belirteç, girişten sonra uygulamaya verilen dijital anahtardır.
A uygulaması eski oturumun belirtecini de reddeder.

## Gerekenler

- Yerel Keycloak `http://localhost:8080` adresinde çalışmalıdır.
- Keycloak'a idpass deposundaki `keycloak.json` dosyası yüklenmiş olmalıdır.
- A uygulaması `idpass-local` istemcisini kullanır. Adresi `http://localhost:5173/` olur.
- B uygulaması `idpass-local-second` istemcisini kullanır. Adresi `http://localhost:5174/` olur.

## Kurulum

Komutları bu klasörde sırayla çalıştırın.

1. Paketi oluşturun: `npm pack ../..`
2. Paketi kurun: `npm install ./atonota-idpass-0.1.0.tgz keycloak-js@26`
3. Sunucuyu başlatın: `npm start`
4. Tarayıcıda `http://localhost:5173/` adresini açın.
5. Aynı tarayıcıda yeni sekmede `http://localhost:5174/` adresini açın.

## Deneme adımları

1. A sekmesinde "Giriş yap" düğmesine basın ve parolayı yazın.
2. B sekmesini yenileyin. B parola sormadan açılır.
3. A sekmesinde "Bu uygulamadan çık" düğmesine basın.
4. B sekmesinde sayfayı yenileyin. B açık kalır.
5. A sekmesini yenileyin. A giriş düğmesini gösterir.
6. A sekmesinde "Giriş yap" düğmesine basın. Keycloak parolayı yeniden sorar.

## Nasıl çalışır

Örnek `SingleAppLogout` sınıfını kullanır.
Bu sınıf yalnız bir uygulamanın oturumunu kapatır.
Keycloak'taki ortak giriş açık kalır.
A uygulaması bir sonraki girişte Keycloak'a `prompt=login` gönderir.
Bu yüzden Keycloak parolayı yeniden sorar.

Korunan veri yalnız geçerli belirteçle açılır.
Önce Keycloak belirteci `userinfo` adresinde denetler.
Sonra idpass belirtecin bu uygulamaya ait olduğunu denetler.
idpass çıkıştan önceki belirteci de reddeder.

## Sınırlar

- Çıkan belirteçlerin listesi sayfanın belleğinde durur.
- A sekmesi yeniden girişten sonra yenilenirse bu liste silinir.
- Keycloak eski belirteci süresi dolana kadar kabul edebilir.
- Gerçek bir sunucu, korunan veriyi kendi tarafında da denetlemelidir.
- Bu örnek canlı Keycloak ile otomatik olarak denenmedi.
- Testler yerel bir Keycloak benzetimiyle çalışır: `tests/id-p232-app-logout.test.mjs`
