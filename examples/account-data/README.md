# Hesap verilerim örneği

Bu örnek hesap merkezinde bir "Hesap verilerim" ekranı gösterir.
Kullanıcı bu ekranda kendi verisini indirir.
Kullanıcı hesabının silinmesini de isteyebilir.
Kullanıcı bu talebi süre dolmadan geri alabilir.

Örnek yeni bir kural yazmaz. Örnek mevcut idpass kodunu bağlar:

- `AccountExport` dosyayı hesap sahibinin kendi belirteciyle hazırlar.
- `OwnDeletionRequests` silme talebini kaydeder ve geri alır.

Hesabı belirteç belirler. Erişim belirteci, Keycloak'ın girişten sonra verdiği kısa ömürlü anahtardır.
Sunucu her istekte belirteci doğrular.
Formda başka bir hesap numarası gelirse sunucu isteği reddeder.

## Akış

1. Kullanıcı "Verimi indir" düğmesine basar.
2. Sunucu yalnız bu kullanıcının profilini ve izinlerini dosyaya yazar.
3. Kullanıcı "Hesabımı sil" düğmesine basar.
4. Ekran talebi geri alma süresini gösterir.
5. Kullanıcı süre dolmadan "Silme talebini geri al" düğmesine basabilir.
6. Talep geri alınırsa hesap açık kalır.

Bu ekran hiçbir hesabı silmez.
Silmeyi `deletion.mjs` içindeki `ApprovedAccountDeletion` yapar.
Bu iş yalnız onaylı talepte ve süre dolunca hesabı siler.

## Sunucuya bağlama

`createAccountData` bir istek işleyicisi döndürür.
İşleyici `Request` alır ve `Response` döndürür.
İşleyici şu bağlantıları ister:

- `verifyAccessToken` hesap sahibinin belirtecini doğrular. Üretimde `KeycloakEntryVerifier` kullanın.
- `deletionProvider` silme alanlarını Keycloak'ta okur ve yazar.
- `withAccountLock` hesabı kilitler. Silme işi de aynı kilidi kullanır.
- `cancelWindowMs` talebin geri alınabileceği süreyi verir.

Her istek `Authorization: Bearer ...` başlığını taşımalıdır.
Uygulamanızın sunucusu bu başlığı eklemelidir.
Başlık yoksa ekran giriş ister.

Bu depoda silme alanlarını yazan hazır bir Keycloak bağlantısı yoktur.
Ortak hesap kilidi de bu depoda yoktur.
Bu yüzden örnek kendi başına çalışan bir sunucu dosyası içermez.

## Hata durumları

- Giriş eskiyse verinin indirilmesi ve silme talebi yeniden giriş ister.
- Süre dolduysa ekran talebin geri alınamayacağını söyler.
- Keycloak başka hesabın kaydını döndürürse dosya hazırlanmaz.
- Sayfaya hiçbir belirteç yazılmaz.

## Test

Depo kökünde şu komutu çalıştırın: `node --test tests/id-p251-account-data.test.mjs`

Test gerçek Keycloak yerine yalıtılmış bir benzetim kullanır.
Test iki deneme hesabıyla çalışır. Gerçek hesap kullanmaz.
Bu test canlı bir Keycloak 26 sunucusundaki denemenin yerine geçmez.
