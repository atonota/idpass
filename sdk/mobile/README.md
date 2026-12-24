# idpass telefon denemesi

Bu araçlar uygulama yüklemez. Telefonun parolasını ve giriş kodlarını istemez.
Her denemede ayrı bir test hesabı kullanın.
İmzalı uygulamayı ve yetkili deneme telefonunu hazırlayın.
Gerçek müşteri hesabı kullanmayın.

## Dönüş bağlantısını hazırlayın

Her uygulama için ayrı bir deneme alanı seçin.
Aynı alanı iki farklı uygulama için kullanmayın.
Aşağıdaki örneği proje dışında `profil.json` dosyasına kaydedin.
Örnek değerleri kendi deneme uygulamanızın bilgileriyle değiştirin.

```json
{
  "callback": "https://telefon.example.org/giris/donus",
  "appleId": "ABCDE12345.org.example.telefon",
  "androidId": "org.example.telefon",
  "certificate": "3A:48:CE:3C:1D:35:60:27:BF:91:0B:02:CC:77:43:AF:C0:64:A6:7B:E2:3D:AE:44:1A:FC:63:41:EF:C8:BD:43"
}
```

`appleId` alanına ön ekli Apple uygulama kimliğini yazın.
`androidId` alanına Android paket adını yazın.
`certificate` alanına uygulama imza sertifikasının SHA-256 parmak izini yazın.
Özel anahtar kullanmayın. Tek sistem için diğer sistemin alanlarını silin.

Aşağıdaki komutları depo kökünde çalıştırın.
`DENEME` değişkeni profil dosyasının bulunduğu klasörü göstermeli.

```sh
node sdk/mobile/links.mjs "$DENEME/profil.json" "$DENEME/baglanti"
```

1. Keycloak içinde herkese açık bir deneme istemcisi seçin.
2. Yetkilendirme kodu akışını ve PKCE S256 korumasını açın.
3. Dönüş adresine yalnız `callback` değerini ekleyin.
4. Deneme alanında `.well-known` dosyalarını yönlendirme olmadan yayımlayın.
5. Sunucunun her dosyayı `application/json` biçiminde sunduğunu doğrulayın.
6. iOS projesine `App.entitlements` içindeki ilişkili alanı ekleyin.
7. Android projesine `AndroidManifest.xml` içindeki dönüş bileşenini ekleyin.
8. Oluşan uygulama bildiriminde yalnız kayıtlı HTTPS dönüşünü kabul edin.

Mevcut sunucu veya uygulama dosyalarının üzerine yazmayın.
[Apple ilişkili alanları](https://developer.apple.com/documentation/xcode/supporting-associated-domains) uygulamayı web alanına bağlar.
[Android bağlantı kuralları](https://developer.android.com/training/app-links/configure-assetlinks) imzalı uygulamanın web alanıyla ilişkisini tanımlar.

## Gerçek telefonu denetleyin

iPhone için Xcode ile eşlenmiş tek bir cihaz bağlayın.
Android için [adb](https://developer.android.com/tools/adb) aracını kurun. Tek bir yetkili USB telefonu bağlayın.
Deneme uygulamasında gerçek Keycloak adresini kullanın.
Uygulama kimliğini kendi deneme paketinizle değiştirin.

```sh
node sdk/mobile/trial.mjs IP-P17 ios org.example.telefon --guide
node sdk/mobile/trial.mjs IP-P17 android org.example.telefon --guide
node sdk/mobile/trial.mjs IP-P18 android org.example.kotlin --guide
node sdk/mobile/trial.mjs IP-P19 ios org.example.swift --guide
node sdk/mobile/trial.mjs IP-B44 android --guide
node sdk/mobile/trial.mjs IP-P03 ios --guide
```

IP-P17 için iki ayrı sonuç gerekir. Her platformu ayrı çalıştırın.
IP-B44 için yeni telefonu bağlayın. Eski telefonu yanında hazır tutun.
IP-P03 ve IP-B44 için sistem adı `ios` veya `android` olabilir.

Araç uygulama denemelerinde paketin telefonda kurulu olduğunu denetler.
Ardından her adım için gözleminizi sorar.
Yanıtları deneme hesabınızla doğrulayın. Denemediğiniz adımı boş bırakın.
`--guide` olmadan araç yalnız cihaz bilgilerini denetler.

Sonuçta `not_run` denemenin eksik kaldığını belirtir.
`failed` başarısız bir gözlemi gösterir.
`review_required` gözlemlerin bağımsız inceleme beklediğini belirtir.
Araç giriş sonucunu kendisi ölçmez. Görevi kapatmaz.
Cihazdan okunan uygulama sürümü eksikse imzalı sürümü ayrıca kaydedin.
Kanıtı yetkili deneme kaydında saklayın. Depoya eklemeyin.
