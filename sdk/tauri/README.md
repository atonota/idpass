# Tauri masaüstü uygulamasında idpass girişi

Keycloak'ta açık istemci kaydedin. İstemciye gizli anahtar koymayın.
Kod akışını ve S256 korumasını açın.

Tauri uygulamasına `deep-link` eklentisini bağlayın.
Uygulamanızın özel adresini Keycloak'a da kaydedin.
Örnekteki adresi kendi alan adınıza göre değiştirin.

```rust
let login = PendingLogin::login(issuer, client_id, "dev.idpass.demo://auth/callback")?;
```

Bu çağrı sistem tarayıcısını açar.
`login` değerini Tauri'nin Rust tarafında saklayın.
Dönüş bağlantısını alınca değeri yalnız bir kez kullanın.
Ağ isteğini `tauri::async_runtime::spawn_blocking` ile ayrı iş parçacığında çalıştırın.

```rust
let identity = tauri::async_runtime::spawn_blocking(move || login.callback(&deep_link)).await??;
```

Hesabı sağlayıcı ve kullanıcı numarasıyla eşleştirin.
Dönüş adresini veya kodu günlüğe yazmayın.

Depo kökünde `node --test tests/id-189.test.mjs` çalıştırın.
Test, tarayıcı çağrısını ve sağlayıcıyı yerel olarak temsil eder.
