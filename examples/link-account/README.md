# Sosyal hesap bağlama örneği

Bu örnek giriş yapmış kişinin sosyal hesabını kendi hesabına bağlar.
Sayfa idpass paketindeki `SignInMethods` sınıfını kullanır.
Bağlama yalnız hesap sahibinin onayıyla olur.

## Kurulum

Komutları bu klasörde sırayla çalıştırın.

1. Paketi oluşturun: `npm pack ../..`
2. Paketi kurun: `npm install ./atonota-idpass-0.1.0.tgz keycloak-js@26`
3. `index.html` dosyasına deneme Keycloak adresini yazın.
4. Aynı dosyaya alan adını ve uygulama numarasını yazın.
5. Sunucuyu başlatın: `npm start`
6. Tarayıcıda `http://127.0.0.1:5173/account` adresini açın.

Uygulamanın dönüş adresi `http://127.0.0.1:5173/account` olmalıdır.
Yalnız deneme hesabı ve test sağlayıcısı kullanın.
Gerçek müşteri hesabı kullanmayın.

## Akış

1. Kişi "Giriş yap" düğmesine basar ve kendi hesabıyla girer.
2. Sayfa bağlı giriş yollarını listeler.
3. Kişi örneğin "Google bağla" düğmesine basar.
4. Sayfa "Google sayfası açılıyor" yazar.
5. Keycloak bağlama işlemini yalnız bu hesap için başlatır.
6. Kişi sağlayıcının sayfasında bağlamayı onaylar.
7. Keycloak kişiyi bu sayfaya geri gönderir.
8. Sayfa sonucu sunucudaki listeden yeniden okur.

Dönüşte üç sonuç olabilir:

- Kişi onay verirse Google hesabı bağlanır. Kişi artık Google ile de aynı hesaba girer. Sistemde tek hesap kalır.
- Kişi sağlayıcının sayfasında vazgeçerse bağlama iptal olur. Hesap değişmez.
- Sosyal hesap başka bir kullanıcıya aitse Keycloak bağlamayı reddeder. Hesap değişmez.

## Güvenlik kuralları

- Sayfa e-posta adreslerini karşılaştırmaz.
- Aynı e-postayı kullanan ayrı bir kimlik hesaba kendiliğinden katılmaz.
- Kişi tek giriş yolunu kaldıramaz. Sayfa önce başka bir giriş yolu bağlamasını ister.
- Sayfa erişim anahtarını ve oturum numarasını ekrana yazmaz.
- idpass dönüşten sonra `code` ve `kc_action` bilgisini adresten siler.
