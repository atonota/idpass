# IP-P05 telefon denemesi

## Gönderim yapmadan sınayın

Depo kökünde Node.js 24 ile testleri çalıştırın.

```sh
node --test tests/id-83.test.mjs tests/twilio-trial.test.mjs
```

Testler örnek yanıt kullanır. Twilio'ya bağlanmaz. Telefona mesaj göndermez.

## Gerçek gönderimden önce

Gerçek SMS ücret doğurabilir. Yalnız izinli deneme hesabını ve numarasını kullanın.
Numarayı önceden [Twilio deneme hesabında doğrulayın](https://www.twilio.com/docs/messaging/api/message-resource).
Gönderen numaranın bu ülkeye mesaj gönderebildiğini kontrol edin.
[Twilio bağlantı anahtarını](https://www.twilio.com/docs/usage/requests-to-twilio) sunucunun gizli bilgi deposundan alın.
Numaraları ülke koduyla ve başında artı işaretiyle yazın.

Sunucu onaylı kullanıcının kimliğini ve numarasını önceden belirler.
Onay bilgilerini tarayıcıdan almayın.
Her izin kimliğini sunucunun gizli bilgi deposunda tutun.
İzin kimliğini günlüğe veya tarayıcıya göndermeyin.
Yeniden başlatmada aynı kimliği kullanın.

## İzni tek kez kaydedin

Yalnız sunucunun erişebildiği kalıcı bir SQLite dosyası kullanın.
Aynı makinedeki bütün süreçler aynı dosyayı kullanmalı.
Dosya yolunu `approvalDatabase` değişkenine tam olarak yazın.
Bu örnek birden fazla makine için uygun değildir.
Aşağıdaki kodu yalnız yetkili onay sırasında çalıştırın.
Gönderim isteği sırasında yeni izin üretmeyin.

```js
import {issueTwilioApproval} from './sdk/sms/twilio-trial.mjs'

const approvalId = issueTwilioApproval({
  approvalDatabase,
  approvedIdentity: {issuer, subject},
  approvedPhone,
})
```

Linux veya macOS üzerinde sunucuya özel bir klasör kullanın.
Klasör izni `0700`, dosya izni `0600` olmalı.
Sunucu yalnızca kendi hesabına ait izin dosyasını açar.
İzin sağlayıcıya, kullanıcıya ve ülke kodlu numaraya bağlıdır.
Veritabanı bunların yalnızca anahtarlı özetini tutar.
Önceki sürümün kişiye bağlanmamış izinleri çalışmaz.
Yeni izin için ayrıca onay alın.

Sunucu mesajı göndermeden önce izin kaydını tek işlemde tüketir.
Dosya eksikse veya izin kullanılmışsa gönderim durur.
Gönderim sonucu bilinmese bile izin yeniden açılamaz.
Kod ve onay işlemi aynı sunucu sürecinde kalır.
Süreç kapanırsa yeni gönderim için yeni onay gerekir.

## Gönderimi hazırlayın


Her deneme için aşağıdaki nesneyi yalnız bir kez oluşturun.
Örnek, depodaki kaynak kodunu kullanır. Ortak paket tanımı değişmez.

```js
import {KeycloakPhoneDirectory} from './phone.mjs'
import {createTwilioTrial} from './sdk/sms/twilio-trial.mjs'

const directory = new KeycloakPhoneDirectory({url, realm, accessToken})
const trial = createTwilioTrial({
  approvalId,
  approvalDatabase,
  approvedIdentity: {issuer, subject},
  approvedPhone,
  from,
  accountSid,
  keySid,
  keySecret,
  directory,
})
```

## Tek mesajla doğrulayın

Sunucu `identity` değerini doğrulanmış oturumdan alır.
Bir sonraki çağrı gerçek SMS gönderimini başlatır.

```js
const {expiresAt} = await trial.request({identity, phone})
```

1. Telefonun tek mesaj aldığını doğrulayın.
2. Geçerli kodu önce başka bir numarayla deneyin.
3. Sunucunun bu numarayı reddettiğini doğrulayın.
4. Aynı kodu onaylı numarayla deneyin.
5. Keycloak kaydında yalnız bu numaranın doğrulandığını kontrol edin.
6. Aynı kodu yeniden deneyin. Sunucu kodu reddetmeli.

Her denemede sunucu aynı nesneyi kullanır.

```js
const {verified} = await trial.confirm({identity, phone, code})
```

Gönderim yanıtı tek başına teslimi kanıtlamaz.
Bağlantı kesilirse sunucu ikinci mesaj göndermez.
Kod beş dakika sonra geçersiz olur.
Süre sınırını ayrıca sınamak için yeni gönderim izni gerekir.
Bu ayrı denemede `expiresAt` zamanına kadar bekleyin.
Kodu ilk kez süre dolduğunda girin. Sunucu kodu reddetmeli.

Yalnız sürümü, ortamı ve gözlenen sonucu kaydedin.
Numara, kod, bağlantı anahtarı ve sunucu yanıtını kaydetmeyin.
