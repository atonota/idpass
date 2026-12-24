# Sosyal giriş denemesi

Bu araç iki girişin aynı Keycloak kullanıcısına ait olduğunu sınar.
Ret yanıtını da ayrı gösterir. Araç Plane görevlerini kapatmaz.

## Deneme ortamı

1. Yalnız onaylı deneme hesaplarını kullanın.
2. Keycloak içinde ayrı bir genel istemci açın.
3. “Standard flow” seçeneğini açın. “Client authentication” kapalı olsun.
4. PKCE ayarını “S256” yapın. İmza türünü “RS256” seçin.
5. Yalnız şu dönüş adresini kaydedin. `http://127.0.0.1:49360/callback`
6. Yanıtta sağlayıcı adresini taşıyan `iss` alanını koruyun.
7. Depodaki `keycloak.json` örneğinin `identity_provider` eşlemesini kullanın.
8. Microsoft için `idp_tenant` eşlemesini de kullanın.
9. Sağlayıcıya ait gerçek deneme uygulamasını Keycloak'a bağlayın.

Sağlayıcının dönüş adresi Keycloak panelinde görünür.
Bu adres `/broker/google/endpoint` gibi biter.
İstemci anahtarını yalnızca sağlayıcının Keycloak ayarına girin.
Araca parola veya anahtar vermeyin.

## Çalıştırma

Node.js 24 ile depo kökünde çalışın.
Örnek sunucu ve istemci adlarını kendi deneme değerlerinizle değiştirin.
Her komut ayrı bir deneme başlatır.

```sh
cd providers/trial
npm ci --ignore-scripts
npm test
ISSUER=https://login.example.invalid/realms/trial
CLIENT=trial-client
node trial.mjs google "$ISSUER" "$CLIENT"
node trial.mjs facebook "$ISSUER" "$CLIENT"
node trial.mjs apple "$ISSUER" "$CLIENT"
node trial.mjs microsoft "$ISSUER" "$CLIENT" "$TENANT_ID"
```

Microsoft için izinli kuruluşun kimliğini `TENANT_ID` değişkenine yazın.
Araç yalnızca bu bilgisayardan gelen istekleri kabul eder.
Terminaldeki adresi her adımda yeni bir özel pencerede açın.
Bir önceki özel pencereyi kapatın. Deneme on dakika sonra durur.

## Sonuçları doğrulama

- **IP-B50.** Google ile girin. İkinci cihazdan aynı hesapla girin.
  İçerik aynı hesaba ait olmalı. Sonra girişi iptal edin.
  Panelde ikinci kayıt ve yeni oturum oluşmadığını doğrulayın.
  İkinci cihaz bağlantısı için izinli Android test telefonunu bağlayın.
  Yalnız deneme sırasında `adb reverse tcp:49360 tcp:49360` kullanın.
  İş bitince `adb reverse --remove tcp:49360` çalıştırın.
- **IP-B51.** Facebook ile doğrulanmış bir hesap kullanın.
  Sonra doğrulanmamış adresi olan ikinci deneme hesabını seçin.
  İlk hesabın bağlantılarını ve oturumlarını panelde karşılaştırın.
  İkinci kullanıcı ilk hesabın verisini görmemeli.
- **IP-P01.** Apple ekranında adresi gizleyin. İkinci girişi tamamlayın.
  Araç ilk yanıtta gizli adresi arar. Sonra kullanıcı kimliklerini karşılaştırır.
  Uygulamadaki eski veriyi ve tek hesap bulunduğunu doğrulayın.
- **IP-P02.** Önce izinli Microsoft kuruluşundan giriş yapın.
  Ardından başka kuruluşa ait deneme hesabını kullanın.
  İkinci kuruluşun oturum alamadığını panelden doğrulayın.

Ret yanıtı tek başına ret nedenini kanıtlamaz.
Sağlayıcı kendi ekranında durursa uygulamaya yanıt gelmeyebilir.
Bu durumda terminali kapatın. Sonucu sağlayıcının denetim kayıtlarından doğrulayın.
Her oturumdan sonra Keycloak ve sağlayıcı oturumlarını kapatın.
Deneme bitince geçici istemciyi kaldırın.

Rapor için sürümü, ortamı, cihaz türünü ve gözlemi yazın.
Dönüş adreslerini, kullanıcı bilgilerini ve oturum verilerini kaydetmeyin.
