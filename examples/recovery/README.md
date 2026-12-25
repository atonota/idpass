# Yeni telefona geçiş örneği

Bu örnek telefonunu kaybeden kullanıcıyı gösterir. Kullanıcı yeni telefonda kurtarma koduyla giriş yapar. Sonra yeni telefona doğrulama uygulamasını kurar.

Sayfa `@atonota/idpass` paketindeki `Idpass` istemcisini kullanır. Kurtarma kodunu ve parolayı yalnız Keycloak görür. Sayfa bu bilgileri görmez ve saklamaz.

## Akış

1. Kullanıcı "Kurtarma koduyla giriş yap" düğmesine basar.
2. Keycloak kendi giriş ekranını açar. Kullanıcı parolasını ve bir kurtarma kodunu yazar.
3. Keycloak kodu bir kez kabul eder. Sonra bu kodu siler.
4. Sayfa bağlı doğrulama uygulamalarını listeler.
5. Kullanıcı kaybettiği telefonun yanındaki "Bu telefonu değiştir" düğmesine basar.
6. Keycloak doğrulama uygulaması kurulum sayfasını açar.
7. Kullanıcı yeni telefondaki uygulamanın ilk kodunu yazar.
8. Keycloak yeni uygulamayı kaydeder ve kullanıcıyı sayfaya geri gönderir.
9. Sayfa eski telefonun bağını bu adımda siler.

Kullanıcı kurulum sayfasını kodsuz kapatabilir. Bu durumda eski bağ silinmez. Sayfa "Eski telefon bağlı kaldı" yazar.

## Kurulum

Komutları bu klasörde sırayla çalıştırın.

1. Paketi oluşturun: `npm pack ../..`
2. Paketi kurun: `npm install ./atonota-idpass-0.1.0.tgz keycloak-js@26`
3. `index.html` dosyasında Keycloak adresini, alan adını ve uygulama numarasını yazın.
4. Sunucuyu başlatın: `npm start`
5. Tarayıcıda `http://127.0.0.1:5175/recovery` adresini açın.

Uygulamanın dönüş adresi bu sitenin `/recovery` yolu olmalıdır. Yerel denemede dönüş adresi `http://127.0.0.1:5175/recovery` olur.

Keycloak alanında kurtarma kodu girişi açık olmalıdır. Bu ayarı Keycloak yöneticisi yapar.

## Testler

Testler `tests/id-p256-recovery.test.mjs` dosyasındadır. Test örneği paketlenmiş istemciyle temiz bir klasörde çalıştırır. Keycloak ve keycloak-js testte benzetimle temsil edilir. Bu yüzden test sonucu canlı kabul sayılmaz.

Gerçek Keycloak sunucusunda ve gerçek telefonla deneme henüz yapılmadı.
