# IP-B58 devir notu: yalıtılmış deneme ortamı

Bu not DevOps sorumlusu için yazıldı. Notu bir ajan hazırladı. Ajan sunucuda hiçbir şeyi değiştirmedi.

Bu not üç devir notunun ikincisidir. Önce IP-B62 yedek işi kurulur. Sonra bu ortam kurulur.

## Amaç

Canlıdan ayrı bir deneme alanı hazırlanır. Alan canlıyla aynı sürümü ve aynı kurulum yolunu kullanır. Yük ölçümü, olay provası ve uyarı denemesi bu alanda yapılır.

Bu alanda üç parça aynı sürüm kaydına bağlanır:

1. Keycloak giriş sunucusu
2. Frappe uygulaması
3. Müşteri örneği

## Yalıtım kuralları

- Deneme ortamı canlı veritabanını kullanmaz. Kendi veritabanı birimi olur.
- Deneme ortamı canlının sır dosyasını kullanmaz. Kendi sır dosyası olur.
- Deneme ortamına gerçek kullanıcı verisi girmez. Yalnız uydurma deneme hesapları girer.
- Deneme anahtarları canlıya girmez. Canlı anahtarlar deneme ortamına girmez.
- Deneme ortamı başlangıçta yalnız Tailscale ağından açılır. Herkese açık DNS kaydı gerekmez.

## Kurulacaklar

### 1. Klasör ve dosyalar

1. Klasörü açın: `mkdir -p /opt/idpass-deneme/realm && chmod 700 /opt/idpass-deneme`.
2. metaops deposundaki `sunucu/idpass-pass/compose.yaml` dosyasını bu klasöre kopyalayın.
3. `secret.env.example` dosyasını `/opt/idpass-deneme/secret.env` adıyla kopyalayın.
4. Sır dosyasına yalnız yeni deneme değerleri yazın. Canlı dosyadan değer kopyalamayın.

### 2. Sürüm

1. Canlı sürümü canlı sır dosyasındaki `IDPASS_REV` satırından okuyun.
2. Aynı değeri deneme sır dosyasına yazın. Böylece iki ortam aynı imajı kullanır.
3. İmajın kimliğini kaydedin: `docker image inspect --format '{{.Id}}' idpass-pass:<sürüm>`.

### 3. Compose ayarları

Kopyalanan `compose.yaml` dosyasında üç şeyi değiştirin:

1. Proje adını `idpass-deneme` yapın.
2. Keycloak portunu başka bir yerel porta bağlayın. Örneğin `127.0.0.1:18190:8080` kullanın.
3. `KC_HOSTNAME` değerini deneme adresine çevirin. Bu adres Tailscale üzerinden açılan adrestir.

Port yalnız `127.0.0.1` adresini dinlemeli. Deneme ortamı dışarıya doğrudan açılmaz.

### 4. Realm

1. Realm dosyasını idpass deposunun aynı commit'inden `realm-uret.sh` ile üretin.
2. Deneme istemcisini ve deneme hesaplarını yalnız bu realm'e ekleyin.
3. Canlı realm'in dışa aktarımını içeri almayın. Canlı dışa aktarım gerçek kullanıcı taşır.

### 5. E-posta

Deneme ortamı gerçek kişilere e-posta göndermez. İki yol vardır:

1. Yerel bir deneme posta sunucusu kullanın. Örneğin Mailpit kullanın.
2. Resend kullanacaksanız ayrı bir anahtar açın. Alıcı olarak yalnız `delivered@resend.dev` adresini kullanın.

### 6. Frappe uygulaması

1. Frappe 16 ile ayrı bir deneme sitesi açın.
2. idpass deposundaki `control/` uygulamasını aynı commit'ten kurun.
3. Siteyi deneme Keycloak'ına bağlayın.

### 7. Müşteri örneği

1. IP-B31 sürüm dosyasını kullanın: `atonota-idpass-<sürüm>.tgz`.
2. Dosyanın özetini `SHA256SUMS` ile denetleyin.
3. Örnek uygulamayı bu paketle boş bir klasörde kurun.

### 8. Sürüm kaydı

Deneme klasörüne bir sürüm kaydı yazın. Kayıt şu bilgileri taşır:

| Bilgi | Örnek |
| --- | --- |
| idpass commit'i | `10eef6d` |
| Keycloak imajının etiketi | `idpass-pass:10eef6d-eposta-dil` |
| Keycloak imajının kimliği | `sha256:...` |
| Frappe uygulamasının commit'i | idpass commit'iyle aynı |
| Müşteri paketinin özeti | `SHA256SUMS` satırı |
| Kurulum tarihi | gün, ay adı, yıl ve gün adı |

Kayıtta sır bulunmaz.

## Doğrulama

1. Keşif belgesini açın. Belgedeki yayıncı adresi deneme adresi olmalı.
2. Deneme hesabıyla müşteri örneğinden giriş yapın.
3. Deneme hesabıyla Frappe deneme sitesine giriş yapın.
4. Canlı ve deneme sır dosyalarının özetlerini karşılaştırın. İki özet farklı olmalı.
5. Deneme Keycloak'ının ortam değişkenlerini okuyun. Canlı veritabanının adresi görünmemeli.
6. Canlı servisin çalışmayı sürdürdüğünü görün. Canlı keşif belgesi 200 yanıtı vermeli.

## Kaynak sınırı

Kurmadan önce sunucunun boş belleğini ölçün. Deneme ortamı canlı servisi yavaşlatmamalı. Bellek darsa önce DevOps sorumlusu kaynak planı yapar.

## Geri dönüş

Deneme ortamını kaldırmak için şu komutu kullanın:

```bash
docker compose --project-directory /opt/idpass-deneme down -v
```

Bu komut yalnız deneme ortamını ve onun birimini siler. Canlı ortam etkilenmez. `-v` seçeneğini canlı klasörde asla kullanmayın.

## Tamamlama kanıtı

Kanıtı IP-B58 görevine yazın:

- sürüm kaydı,
- doğrulama adımlarının sonuçları,
- geri dönüş komutu.
