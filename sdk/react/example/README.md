# React ile idpass girişi

Bu örnek `@atonota/idpass` paketini bağımsız bir React projesinde çalıştırır.
Uygulama `Profil` ve `Ayarlar` ekranları arasında geçiş yapar.
`Profil` ekranı `useIdpassLogin` kancasını kullanır.

## Kurulum ve derleme

Depo kökünde paketi üretin ve temiz bir örnek kopyasına kurun:

```sh
npm pack
cd sdk/react/example
npm install --ignore-scripts ../../../atonota-idpass-0.1.0.tgz
IDPASS_URL=http://localhost:8080 IDPASS_REALM=idpass-deneme IDPASS_CLIENT=idpass-react-ornek npm run build
```

Derlenen `dist/` klasörü statik bir yerel HTTP sunucusuyla açılır.
Keycloak üzerinde genel istemci için kod akışı (`Standard flow`) ve `S256` PKCE zorunluluğu açık olmalıdır.
Dönüş adresi uygulamanın kök adresidir (örneğin `http://localhost:4173/`).
Yalnız yalıtılmış deneme hesapları kullanın.
