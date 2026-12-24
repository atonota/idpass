# idpass Vue örneği

Bu klasör `@atonota/idpass` paketini ve `@atonota/idpass/sdk/vue/login` giriş bileşenini kullanan küçük ve bağımsız bir Vue 3 projesidir.
Uygulama S256 PKCE kod akışıyla giriş başlatır, dönüşte imzayı ve `nonce` değerini `IdentityTokenVerifier` ile doğrular ve ekran durumuna ham oturum anahtarı taşımaz.
Profil bileşeni kapandığında Vue kapsam aboneliği sonlanır; geciken yanıtlar kapalı bileşeni yeniden çizmez.

## Temiz klasörde kurulum ve derleme

Depo kökünde paketi üretin, örnek klasörü ayrı bir çalışma dizinine kopyalayın ve yalnızca üretilen paketi kurun:

```sh
npm pack --pack-destination /tmp/idpass-deneme
cp -R sdk/vue/example /tmp/idpass-deneme/vue-ornek
cd /tmp/idpass-deneme/vue-ornek
npm install --ignore-scripts --save-exact ../atonota-idpass-0.1.0.tgz
IDPASS_URL=http://localhost:8080 IDPASS_REALM=idpass-local IDPASS_CLIENT=idpass-local npm run build
```

Derleme çıktısı `dist/index.html` ve `dist/app.js` dosyalarına yazılır.
Denemelerde yalnız yerel ve yalıtılmış deneme hesapları kullanın; üretim bilgilerini veya gerçek kullanıcı verilerini yazmayın.
