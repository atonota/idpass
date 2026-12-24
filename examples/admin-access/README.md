# İkinci doğrulamalı yönetim paneli örneği

Bu örnek yönetici oturumunda ikinci doğrulama adımını (`pwd` + `otp`) hem panelde hem sunucuda zorunlu kılar.
Yeni yönetici ilk girişte doğrulama uygulamasını bağlayana ve kodla yeniden girene kadar panel açılmaz.
Mevcut yönetici parola ve geçerli doğrulama koduyla girdiğinde panel açılır ve oturum süresi değişikliği kaydedilir.

Örnek yeni bir yetki kuralı yazmaz; doğrudan ürün denetimini bağlar:

- Sunucuda `KeycloakAdmin`, `IdentityConfigManager` ve `identityConfigHandler` çalışır.
- Tarayıcıda `Idpass`, `IdentityConfigGateway` ve `IdentityConfigPanel` çalışır.

## İstemci iddialarına güvenilmez

Sunucu istemciden gelen hiçbir rol veya ikinci adım iddiasına (`X-Role`, `X-Amr`, çerez, sorgu parametresi, JSON alanı veya doğrulanmamış belirteç içeriği) güvenmez:

1. Erişim belirteci önce Keycloak `userinfo` uç noktasında doğrulanır (`KeycloakAdmin.accountOf`).
2. Hesabın etkinliği ve `idpass-admin` rolü sunucunun hizmet anahtarıyla doğrudan Keycloak yönetim API'sinden okunur (`KeycloakAdmin.user`, `KeycloakAdmin.realmRoles`).
3. Giriş yöntemleri (`amr`) yalnız Keycloak'ın kabul ettiği aynı belirteçten okunur (`KeycloakAdmin.signInMethods`) ve `SecondFactorPolicy` hem parola (`pwd`) hem doğrulama kodu (`otp`) kanıtını arar.
4. Yalnız parolayla açılmış bir oturum sonradan yönetici rolü alsa bile sunucu `/admin/identity-config/*` isteklerini `403` ile reddeder.

## Yerel deneme kurulumu

Bu örneği yalnız yalıtılmış bir Keycloak deneme alanıyla çalıştırın. Gerçek müşteri veya üretim hesabı kullanmayın.

1. Deneme alanında `view-realm`, `manage-realm` ve `view-users` yetkili bir hizmet istemcisi tanımlayın.
2. Tarayıcı denemesi için `keycloak-js@26` paketini kurun.
3. Ortam değişkenlerini verin: `IDPASS_URL`, `IDPASS_REALM`, `IDPASS_ADMIN_CLIENT`, `IDPASS_ADMIN_SECRET`.
4. Depo kökünde sunucuyu başlatın: `node examples/admin-access/server.mjs`
5. Tarayıcıda `http://127.0.0.1:5173/admin` adresini açın.

## Doğrulama sınırı

Depo kökünde `node --test tests/id-p227-admin-access.test.mjs` komutu bu örneğin HTTP sunucusunu ve panelini `127.0.0.1` üzerinde yalıtılmış bir Keycloak 26 benzetimiyle sınar.
Bu deneme canlı Keycloak 26 sunucusunun ve fiziksel doğrulama cihazının yerine geçmez; deneme sonucu canlı kabul sayılmaz.
