# Eklentide yerel giriş denemesi

Bu örnek yalnız deneme verisi kullanır. Yerel sunucu Keycloak yanıtlarını taklit eder.
Sistem gerçek hesap açmaz. Deneme anahtarını her çalıştırmada yeniden üretir.

## Örneği çalıştırma

1. Node.js 24 ve Chrome for Testing kullanın.
2. `IDPASS_CHROME` değişkenine tarayıcının tam dosya yolunu verin.
3. Depo kökünde `node examples/extension/start.mjs` komutunu çalıştırın.
4. Deneme bitene kadar terminali açık tutun.

Örnek, `@atonota/idpass` paketini kullanır. Ayrı bir projede de deneyebilirsiniz.
Bunun için örnek klasörünü kopyalayın. Projeye yerel idpass paketini kurun.

## Girişi başlatma

1. Chrome for Testing içinde boş bir deneme profili açın.
2. `chrome://extensions` sayfasında geliştirici modunu açın.
3. Terminaldeki iki eklenti klasörünü ayrı ayrı yükleyin.
4. Terminalin gösterdiği deneme sayfasını açın.
5. Sayfanın geliştirici konsolunda şu komutları sırayla çalıştırın.

```js
const request = await chrome.runtime.sendMessage({type: 'beginLogin'})
const message = {type: 'takeResult', requestId: request.value.requestId}
await chrome.runtime.sendMessage(message)
await chrome.runtime.sendMessage(message)
```

İlk yanıtta `authenticated` değeri `true` olmalıdır.
İkinci denemede eklenti aynı sonucu yeniden vermemelidir.
Denemeyi bitirmek için terminalde Ctrl+C tuşlarına basın.
Program geçici klasörleri ve imzalı paketi siler.

## İki eklentiyi birlikte sınama

Depo kökünde `node --test tests/id-p303.test.mjs` komutunu çalıştırın.
Tarayıcı yoksa testler atlanır. Atlanan testler başarı sayılmaz.

Chrome, kayıtlı eklenti için imzalı bir CRX dosyası oluşturur.
Test, paketin biçimini ve açık anahtarını kontrol eder.
Tarayıcı iki eklentiyi kaynak klasörlerinden yükler.
Bu işlem imzalı dosyanın kurulumunu doğrulamaz.

24 Aralık 2026 Perşembe günü macOS 26.5.1 üzerinde deneme yaptık.
Node.js 24.21.0, idpass 0.1.0 ve Chrome for Testing 159.0.8154.6 kullandık.

| Deneme | Beklenen sonuç | Gözlenen sonuç |
| --- | --- | --- |
| ID-P303-A | Yalnız kaydı olan eklenti giriş sonucunu bir kez alır. | Eklenti sonucu aldı. İkinci istek reddedildi. |
| ID-P303-B | Başka eklenti veya pencere sonucu alamaz. | Tarayıcı kayıtsız eklentiye kod vermedi. Diğer sayfa sonucu alamadı. |
