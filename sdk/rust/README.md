# Rust sunucusunda idpass girişi

Keycloak'ta gizli anahtarlı bir istemci kaydedin.
Kod akışını ve S256 korumasını açın.
Uygulamanın dönüş adresini eksiksiz kaydedin.

Her tarayıcı için sunucuda ayrı bir `Session` saklayın.

```rust
let mut session = Session::default();
let url = session.login(issuer, client_id, secret, callback_url)?;
```

Tarayıcıyı `url` adresine yönlendirin.
Dönüşte aynı oturumu açın. Adresi güvenilir sunucu ayarından alın.
İsteğin gerçek yolunu ve sorgusunu bu adrese ekleyin.

```rust
let old_id = session.id().to_owned();
session.callback(&returned_url)?;
let new_id = session.id();
let identity = session.identity();
```

Eski oturum anahtarını yenisiyle tek işlemde değiştirin.
Yeni anahtarı yalnız güvenli çerezle gönderin.
Çereze `Secure`, `HttpOnly` ve `SameSite=Lax` ekleyin.
Hesabı sağlayıcı ve kullanıcı numarasıyla eşleştirin.

Depo kökünde `node --test tests/id-201.test.mjs` çalıştırın.
Test yerel anahtarla imzalanmış yanıtlar kullanır.
