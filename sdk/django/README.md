# Django ile idpass girişi

Komutları depo kökünde çalıştırın.

```sh
python -m pip install -r sdk/django/tests/requirements.txt
python -m pytest -q sdk/django/tests/test_id_185.py
```

Keycloak'ta sunucu istemcisi oluşturun. Kod akışını ve S256 korumasını açın.
Dönüş adresini `https://app.example/idpass/callback` olarak kaydedin.
Örnek alan adını uygulamanızın adresiyle değiştirin.

Django ayarlarında sunucu oturumlarını kullanın. Aşağıdaki ayarları ekleyin.
Bu örnekte yalnız idpass ile giriş açıktır.

```python
from os import environ
from sdk.django.config import idpass_settings


def find_user(issuer, subject):
    from accounts.models import Identity

    link = Identity.objects.filter(issuer=issuer, subject=subject).select_related("user").first()
    return link.user if link else None


globals().update(
    idpass_settings(
        issuer=environ["IDPASS_ISSUER"],
        client_id=environ["IDPASS_CLIENT_ID"],
        client_secret=environ["IDPASS_CLIENT_SECRET"],
        callback_url="https://app.example/idpass/callback",
        find_user=find_user,
    )
)
LOGIN_REDIRECT_URL = "/"
```

`Identity` örneğini kendi hesap tablonuzla değiştirin.
Sağlayıcı ve kullanıcı numarası birlikte tekil olmalıdır.
Eşleşme yoksa uygulama girişi reddeder.

Uygulamanın adres listesine `path("", include("sdk.django.login"))` ekleyin.
Girişi `/idpass/login` adresinden başlatın.
Sunucuda yalnız `sdk/django/requirements.txt` paketlerini kurmanız yeterlidir.
