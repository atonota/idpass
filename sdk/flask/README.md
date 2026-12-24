# Flask ile idpass girişi

Komutları depo kökünde çalıştırın.

```sh
python -m pip install -r sdk/flask/tests/requirements.txt
python -m pytest -q sdk/flask/tests/test_id_186.py
```

Keycloak'ta sunucu istemcisi oluşturun. Kod akışını ve S256 korumasını açın.
Dönüş adresini `https://app.example/idpass/callback` olarak kaydedin.
Örnek alan adını uygulamanızın adresiyle değiştirin.

Flask uygulamasının gizli oturum anahtarını sunucudan alın.
Bütün çalışanlar aynı güvenli önbelleği kullanmalıdır.
Önbellek `get`, `set(key, value, timeout)` ve `delete` işlemlerini desteklemelidir.

```python
from os import environ
from sdk.flask.login import install_idpass

app.config.update(SESSION_COOKIE_SECURE=True, SESSION_COOKIE_SAMESITE="Lax")
install_idpass(
    app,
    issuer=environ["IDPASS_ISSUER"],
    client_id=environ["IDPASS_CLIENT_ID"],
    client_secret=environ["IDPASS_CLIENT_SECRET"],
    callback_url="https://app.example/idpass/callback",
    transaction_cache=shared_cache,
)
```

Girişi `/idpass/login` adresinden başlatın.
Başarılı giriş mevcut oturum verilerini temizler.
Uygulama, `session["idpass"]` içindeki sağlayıcıyı ve kullanıcı numarasını birlikte kullanır.
Sunucuda yalnız `sdk/flask/requirements.txt` paketlerini kurmanız yeterlidir.
