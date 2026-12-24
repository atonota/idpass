# Cihazlarım örneği

Bu örnek hesap merkezinde bir "Cihazlarım" ekranı gösterir.
Ekran hesabın açık cihazlarını listeler.
Her diğer cihazın yanında bir "Kapat" düğmesi vardır.
Kullanılan cihazın yanında düğme yoktur.
Ekranın altında giriş geçmişi görünür.

Örnek yeni bir kural yazmaz. Örnek mevcut idpass kodunu bağlar:

- `SecurityCenter.closeDevice` seçilen cihazın oturumlarını kapatır.
- `KeycloakAccountDevices` cihaz listesini Keycloak'tan okur.
- `LoginHistory` giriş kayıtlarını Keycloak'tan okur.

## Akış

1. Kullanıcı bilgisayarda hesap merkezini açar.
2. Ekran bilgisayarı ve telefonu gösterir.
3. Kullanıcı telefonun yanındaki "Kapat" düğmesine basar.
4. Keycloak yalnız telefonun oturumunu kapatır.
5. Ekran "kapatıldı" bildirimini gösterir. Bilgisayar açık kalır.
6. Telefon artık yeni oturum bilgisi alamaz.

## Yerel deneme

Bu örneği yalnız bir Keycloak deneme alanıyla çalıştırın.
Gerçek kullanıcı ve gerçek cihaz kullanmayın.

1. Deneme alanında `view-events` yetkili bir hizmet istemcisi açın.
2. Ortam değişkenlerini verin: `IDPASS_URL`, `IDPASS_REALM`, `IDPASS_EVENTS_CLIENT`, `IDPASS_EVENTS_SECRET`.
3. Bu klasörde sunucuyu başlatın: `node server.mjs`
4. Sunucu `http://127.0.0.1:5174/devices` adresinde açılır.

Her istek hesap sahibinin erişim belirtecini taşımalıdır.
Erişim belirteci, Keycloak'ın girişten sonra verdiği kısa ömürlü anahtardır.
Belirteç `Authorization: Bearer ...` başlığıyla gelir.
Uygulamanızın sunucusu bu başlığı eklemelidir.
Başlık yoksa ekran giriş ister.

## Hata durumları

- Kullanıcı kendi cihazını kapatmak isterse ekran çıkış yapmasını söyler.
- Cihaz daha önce kapatılmışsa ekran "bulunamadı" der.
- Giriş geçmişi okunamazsa cihaz listesi yine görünür.
- Sayfaya hiçbir belirteç veya oturum numarası yazılmaz.

## Test

Depo kökünde şu komutu çalıştırın: `node --test tests/id-p258-example.test.mjs`

Test gerçek Keycloak yerine yalıtılmış bir benzetim kullanır.
Bu test iki fiziksel cihazla yapılan denemenin yerine geçmez.
