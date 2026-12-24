# Hesap giriş örneği

Bu örnek müşteri alanının hesap giriş sayfasını gösterir.

Sayfada üç bilgi birlikte durur:

- sağlayıcının adı ve adresi,
- "Hesap merkezine git" bağlantısı,
- giriş yardımı bağlantıları.

Sayfa `customerSignInLink` ve `LoginHelp` kodunu kullanır. Bu kod `@atonota/idpass/login-help` paketindedir.

## Hangi adresler reddedilir

Sayfa yalnız gerçek hizmet adresine bağlantı verir. Şu adresler reddedilir:

- `localhost` ve IP adresleri,
- `.local`, `.test`, `.example` ve `.invalid` ile biten adresler,
- `example.com`, `example.net` ve `example.org` adresleri,
- `https` ile başlamayan adresler.

Sağlayıcı da doğrulanır. Sayfa önce sağlayıcının OpenID ayar belgesini okur. Belge aynı sağlayıcı adresini vermezse bağlantı oluşmaz.

Bir adres reddedilirse sayfa bağlantı göstermez. Sayfa 503 durumuyla "Hesap bağlantısı şu an kullanılamıyor" yazar. Reddedilen adres müşteriye gösterilmez.

## Gerçek ortamda deneme

Bu deneme henüz yapılmadı. Denemeyi gerçek ortamın sorumlusu yapar.

1. Depo kökünde terminali açın.
2. Gerçek sağlayıcı adını `IDPASS_PROVIDER` değişkenine yazın.
3. Gerçek Keycloak alan adresini `IDPASS_ISSUER` değişkenine yazın. Örnek biçim: `https://<alan-adı>/realms/<alan>`.
4. Hesap merkezi ayrıysa adresini `IDPASS_ACCOUNT_CENTER` değişkenine yazın. Boş kalırsa bağlantı Keycloak hesap ekranına gider.
5. Destek adresini `IDPASS_HELP_URL` değişkenine yazın.
6. `node examples/account-entry/server.mjs` komutunu çalıştırın.
7. Terminalde görünen adresi tarayıcıda açın.
8. "Hesap merkezine git" bağlantısına basın. Hesap merkezi açılmalı.
9. Yardım bağlantısına basın. Destek sayfası açılmalı.

Sunucu yalnız `127.0.0.1` adresini dinler. Varsayılan kapı 5174'tür. Kapıyı `PORT` değişkeniyle değiştirebilirsiniz.

## Testler

Testler `tests/id-p273-account-entry.test.mjs` dosyasındadır. Testler gerçek hizmete bağlanmaz. Sağlayıcı belgesi testte benzetimle verilir. Bu yüzden test sonucu canlı kabul sayılmaz.
