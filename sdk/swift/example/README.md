# idpass Swift örneği

Bu küçük iOS uygulaması `sdk/swift` paketini kullanır.
Uygulama gerçek hesap veya üretim adresi içermez.

## Derleme

Aşağıdaki komutu depo kökünde çalıştırın.

```sh
xcodebuild -project sdk/swift/example/IdpassOrnek.xcodeproj -scheme IdpassOrnek -destination 'generic/platform=iOS Simulator' CODE_SIGNING_ALLOWED=NO build
```

## Telefonda deneme

1. Yalıtılmış deneme Keycloak istemcisini hazırlayın.
2. `IdpassOrnek/Deneme.swift` içindeki örnek adresleri değiştirin.
3. `App.entitlements` içindeki alanı dönüş adresinin alanıyla değiştirin.
4. Xcode içinde kendi geliştirici ekibinizi seçin.
5. Uygulamayı eşlenmiş iPhone'a kurun.
6. `node sdk/mobile/trial.mjs IP-P19 ios org.example.swift --guide` komutunu çalıştırın.

Dönüş adresi kayıtlı HTTPS bağlantısı olmalıdır.
`Deneme.verifier` adresi sizin sunucunuzdur.
Sunucu kimlik belgesinin imzasını, sağlayıcısını, istemcisini ve süresini doğrular.

## İptal davranışı

Giriş beklerken "Girişi iptal et" düğmesine basabilirsiniz.
Paket bu durumda bekleyen girişi siler.
Eski girişin geç gelen dönüşü reddedilir.
Ardından "Giriş yap" ile yeni giriş başlar.

Benzetici denemesi gerçek telefon kabulü sayılmaz.
