# Bağlı uygulamalar örneği

Bu örnek hesap ekranında bağlı uygulamaları listeler.
Kullanıcı bir uygulamanın iznini bu ekrandan kaldırır.
Örnek yalnız mevcut `@atonota/idpass/consent` kodunu kullanır.

## Kullanım

Sayfanızda boş bir öğe açın.
Sonra `mountConsentScreen` işlevini çağırın.

```js
import {mountConsentScreen} from './page.mjs'

mountConsentScreen(document.getElementById('apps'), {auth, adapter})
```

`auth` değeri idpass istemcisidir.
`adapter` değeri aynı girişin keycloak-js nesnesidir.
Görünümü sizin sayfanızın stilleri belirler.

## Akış

1. Ekran açılınca izin verilen uygulamalar listelenir.
2. Kullanıcı bir uygulamada "İzni kaldır" düğmesine basar.
3. Giriş 5 dakikadan eskiyse Keycloak yeniden giriş ister.
4. Doğrulama bitmeden izin kalkmaz.
5. Doğrulama biterse izin kalkar. Uygulama listeden silinir.

Kullanıcı doğrulamayı iptal ederse izin kalır.
Doğrulama başka hesapla biterse de izin kalır.
Bu iki durumda liste değişmez ve ekranda bir uyarı çıkar.

## Doğrulama

Örneği `tests/id-p259-consents.test.mjs` dosyası dener.
Testte Keycloak yerine yalıtılmış bir benzetim çalışır.
Canlı Keycloak 26 ile deneme yapılmadı.
