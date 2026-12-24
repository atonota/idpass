# idpass giriş kaydı örneği

Bu örnek başarılı ve hatalı girişlerin güvenli kaydını gösterir.
Sayfa `fromFrappe` istemcisini paketten alır.
Her giriş sonucu listede bir satır olur.

## Kurulum

Komutları bu klasörde sırayla çalıştırın.

1. Paketi oluşturun: `npm pack ../..`
2. Paketi kurun: `npm install ./atonota-idpass-0.1.0.tgz keycloak-js@26`
3. `index.html` dosyasına Keycloak adresini yazın.
4. Aynı dosyaya realm adını ve uygulama numarasını yazın.
5. Sunucuyu başlatın: `npm start`
6. Tarayıcıda `http://127.0.0.1:5173/` adresini açın.

Uygulamanın dönüş adresi bu sitenin kök yolu olmalıdır.
Örneğin yerel denemede dönüş adresi `http://127.0.0.1:5173/` olur.

## Kayıtta ne var

Her satırda yalnız üç bilgi bulunur:

- giriş zamanı,
- sonuç kodu, örneğin `login_succeeded` ya da `invalid_grant`,
- istek numarası.

Keycloak istek numarası verirse sayfa bu numarayı kullanır.
Giriş dönüşünde numara yoksa sayfa kendi istek numarasını üretir.
Bu numarayla tarayıcıdaki satırı uygulama kaydında bulabilirsiniz.
Yerel numara Keycloak olay kaydında görünmez.

Kayıtta parola, oturum bilgisi, erişim anahtarı ve hata metni bulunmaz.
Başlıklar ve adres de kayda girmez.
Sayfa bu alanları kendisi de bir kez daha süzer.

## Frappe içinde

Frappe sayfasında `frappe.boot` değeri vardır.
Örnek bu değeri yalnız dil için kullanır.
Kimliği her zaman Keycloak doğrular.

Satırlar bu tarayıcı sekmesinde saklanır.
Sekme kapanınca satırlar silinir.
En çok son 20 giriş tutulur.
