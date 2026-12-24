# idpass düğmesi örneği

Bu örnek temiz bir projede "idpass ile oturum aç" düğmesini gösterir.
Kullanıcı girişten sonra korumalı profil sayfasına döner.
Kullanıcı girişi iptal ederse düğme yeniden çalışır.

## Kurulum

Komutları bu klasörde sırayla çalıştırın.

1. Paketi oluşturun: `npm pack ../..`
2. Paketi kurun: `npm install ./atonota-idpass-0.1.0.tgz keycloak-js@26`
3. `index.html` dosyasında `idpass-app` değerine uygulama numaranızı yazın.
4. Sunucuyu başlatın: `npm start`
5. Tarayıcıda `http://127.0.0.1:5173/profile` adresini açın.

Uygulama numarasının dönüş adresi bu sitenin `/cb` yolu olmalıdır.
Örneğin yerel denemede dönüş adresi `http://127.0.0.1:5173/cb` olur.
Dönüş adresi eşleşmezse sayfa girişi başlatmaz.

## Akış

1. Kullanıcı profil sayfasında düğmeye basar.
2. Keycloak kendi giriş ekranını açar.
3. Kullanıcı giriş yaparsa sayfa profil içeriğini gösterir.
4. Kullanıcı iptal ederse sayfa bir uyarı gösterir. Düğme yeniden basılabilir.

Sayfa girişten sonra adresi yeniden yüklemeden değiştirir.
Böylece keycloak-js bellekteki oturumu kaybetmez.
