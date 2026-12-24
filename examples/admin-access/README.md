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
2. Aynı alanda tarayıcı için ayrı bir istemci oluşturun. “Client authentication” ayarını kapatın. “Standard flow” ayarını açın. PKCE yöntemini `S256` seçin.
3. “Valid redirect URIs” alanına `http://127.0.0.1:5173/admin` yazın. “Web origins” alanına `http://127.0.0.1:5173` yazın. Farklı bir bağlantı noktası kullanıyorsanız iki adresi de güncelleyin.
4. Sunucuda `IDPASS_URL` ve `IDPASS_REALM` değerlerini belirleyin. Tarayıcı da bu adresi ve alanı kullanır. Tarayıcı istemcisinin adını `IDPASS_PUBLIC_CLIENT` değişkenine yazın.
5. Hizmet istemcisinin adını `IDPASS_ADMIN_CLIENT` değişkenine yazın. Gizli anahtarı yalnız sunucuda `IDPASS_ADMIN_SECRET` değişkeninde tutun.
6. Depo kökünde `npm install --ignore-scripts --no-save --no-package-lock keycloak-js@26` komutunu çalıştırın.
7. Depo kökünde `node examples/admin-access/server.mjs` komutunu çalıştırın.
8. Tarayıcıda `http://127.0.0.1:5173/admin` adresini açın.

## Doğrulama sınırı

Depo kökünde `node --test tests/id-p227-admin-access.test.mjs` komutu bu örneğin HTTP sunucusunu ve panelini `127.0.0.1` üzerinde yalıtılmış bir Keycloak 26 benzetimiyle sınar.
Bu deneme canlı Keycloak 26 sunucusunun ve fiziksel doğrulama cihazının yerine geçmez; deneme sonucu canlı kabul sayılmaz.
