# idpass dil, hesap seçimi ve giriş yardımı örneği

Bu örnek sağdan sola dil seçimini (`ar`), iki kurum arasında hesap değiştirmeyi (`switchAccount()`) ve `LoginHelp` ile giriş yardımı ekranından hesaba dönüşü aynı sayfada gösterir.
Kurum değiştiğinde veya oturum kapandığında önceki hesap ve önceki kurumun yardım bağlantısı ekranda kalmaz.

## Kurulum

Varsayılan Keycloak kurulumu bu iki kurumun ayarlarını içermez.
Önce yerel deneme ortamınızı hazırlayın.

1. Keycloak üzerinde `idpass-local` alanını seçin.
2. `idpass-local` istemcisini açın.
3. Dönüş adreslerine `http://127.0.0.1:5173/cb` ekleyin.
4. İzin verilen sitelere `http://127.0.0.1:5173` ekleyin.
5. İki deneme sağlayıcısını `kurum-a-sso` ve `kurum-b-sso` adlarıyla tanımlayın.

Komutları bu klasörde sırayla çalıştırın.

1. Paketi oluşturun: `npm pack ../..`
2. Paketi kurun: `npm install ./atonota-idpass-0.1.0.tgz keycloak-js@26`
3. `index.html` içindeki `idpass-*` meta etiketlerini yerel deneme ortamınıza göre güncelleyin.
4. Sunucuyu başlatın: `npm start`
5. Tarayıcıda `http://127.0.0.1:5173/` adresini açın.

## Akış

1. Kullanıcı dili Arapça (`العربية`) seçtiğinde sayfa yönü sağdan sola (`dir="rtl"`) döner, sayısal doğrulama kodu sırası soldan sağa (`dir="ltr"`) kalır.
2. Kullanıcı birinci kurum hesabıyla giriş yaptıktan sonra **Hesap değiştir** düğmesiyle Keycloak hesap seçicisini (`prompt=select_account`) açar ve ikinci kurum hesabını seçer.
3. **Yardım ekranını aç** düğmesi mevcut `LoginHelp` kayıtlarından yalnız seçili kurumun doğrulanmış destek adresini ve genel desteği Arapça etiketlerle gösterir; önceki kurumun adresi gösterilmez.
4. **Hesaba dön** düğmesi aynı oturumu kaybetmeden seçili hesaba ve kuruma Arapça sağdan sola görünümde döner.

## Doğrulama sınırı

`node --test tests/id-p302-example.test.mjs` komutu bu örneği temiz bir geçici klasörde paketlenmiş `@atonota/idpass` paketiyle ve yalıtılmış deneme sağlayıcısıyla sınar.
Bu deneme canlı Keycloak hesap seçicisinin, kurumsal kimlik sağlayıcısının ve gerçek tarayıcı doğrulamasının yerine geçmez. Denemelerde gerçek müşteri verisi kullanmayın.
