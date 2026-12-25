# IP-B37 devir notu: giriş arızası nöbetçiye ulaşsın

Bu not DevOps sorumlusu için yazıldı. Notu bir ajan hazırladı. Ajan sunucuda hiçbir şeyi değiştirmedi.

Bu not üç devir notunun üçüncüsüdür. Deneme önce IP-B58 deneme ortamında yapılır.

## Amaç

Giriş hataları bir eşiği aşınca nöbetçiye uyarı gider. Uyarıda sorumlu servis ve sürüm görünür. Uyarıda kişisel veri bulunmaz.

## Keycloak ölçümleri

Keycloak 26.8.2 giriş olaylarından ölçüm üretir. Ajan bunu 25 Aralık 2026 Cuma günü yerel bir kopyada denedi.

Gereken ayarlar şunlardır:

```text
--features=update-email,recovery-codes,user-event-metrics
--metrics-enabled=true
--event-metrics-user-enabled=true
--event-metrics-user-tags=realm,clientId
--event-metrics-user-events=login,code_to_token,refresh_token
```

İlk satır canlı compose dosyasındaki özellik listesini korur. Yalnız `user-event-metrics` eklenir.

Ölçümler yönetim portunda durur. Bu port 9000'dir. Adres `/metrics` olur.

Yerel denemede üç yanlış parola şu satırı üretti:

```text
keycloak_user_events_total{client_id="admin-cli",error="invalid_user_credentials",event="login",realm="master"} 3.0
```

Satırda kullanıcı adı, e-posta ve IP adresi yoktur. Bu yüzden uyarı kişisel veri taşımaz.

## Kurulacaklar

### 1. Ölçüm portu

1. compose dosyasında 9000 portunu yalnız `127.0.0.1` adresine bağlayın. Örneğin `127.0.0.1:19000:9000` kullanın.
2. Portu dışarıya açmayın. Caddy `/metrics` yolunu zaten 404 ile kapatır.

### 2. Ölçüm toplayıcı

Sunucuda bir izleme yığını varsa onu kullanın. Yoksa Prometheus ve Alertmanager önerilir.

Toplayıcı Keycloak'ı okurken iki sabit etiket eklesin:

| Etiket | Değer |
| --- | --- |
| `service` | `idpass-pass` |
| `version` | `IDPASS_REV` değeri, örneğin `10eef6d-eposta-dil` |

Sürüm değişince `version` etiketini de güncelleyin. Böylece uyarı hangi sürümün bozulduğunu gösterir.

### 3. Uyarı kuralları

İki kural önerilir. Eşikler öneridir. Kesin değeri ürün sahibi IP-S01 kararında onaylar.

1. Birinci kural hata oranına bakar. Son 10 dakikada en az 20 giriş denemesi olabilir. Bunların yarısından çoğu hatalıysa uyarı verin.
2. İkinci kural erişime bakar. Keşif belgesi 2 dakika açılmazsa uyarı verin. Belgenin adresi `/realms/platform/.well-known/openid-configuration` olur.

Hata oranı kuralı için örnek Prometheus ifadesi şudur:

```text
sum(increase(keycloak_user_events_total{event="login",error!=""}[10m]))
  / sum(increase(keycloak_user_events_total{event="login"}[10m])) > 0.5
and sum(increase(keycloak_user_events_total{event="login"}[10m])) >= 20
```

Yanlış parola da hata sayılır. Bu yüzden eşik yüksek tutuldu. Tek bir kişinin yanlış parolası uyarı başlatmaz.

### 4. Uyarı metni

Uyarı metni şu bilgileri taşır:

- servis adı,
- sürüm,
- realm adı,
- hata oranı,
- uyarının başladığı saat.

Uyarı metni kullanıcı adı, e-posta, IP adresi ve belirteç taşımaz.

### 5. Nöbetçi kanalı

Uyarının gideceği kanalı DevOps sorumlusu seçer. Örneğin telefon bildirimi ya da e-posta olabilir. Kanal nöbetçinin gece de göreceği bir yer olmalı.

## Doğrulama

Bu adımları IP-B58 deneme ortamında yapın. Canlı sunucuda hata üretmeyin.

1. Deneme ortamına bir deneme hesabı açın.
2. Bu hesapla 10 dakika içinde en az 20 yanlış parola deneyin.
3. Uyarının nöbetçi kanalına ulaştığını görün. Ulaşma saatini yazın.
4. Uyarıda servis adının ve sürümün göründüğünü denetleyin.
5. Uyarıda kişisel veri olmadığını denetleyin.
6. Denemeyi durdurun. Uyarının kapandığını görün. Kapanış saatini yazın.
7. Deneme ortamının Keycloak'ını durdurun. Erişim uyarısının geldiğini görün.

Keycloak 5 yanlış paroladan sonra hesabı geçici olarak kilitler. Kilitli hesabın denemeleri de hata olayı üretir. Bu durum denemeyi bozmaz.

## Canlıya geçiş

Deneme geçince aynı ayar canlıya geçer. Canlı değişikliği proje sahibinin açık onayını ister. Değişiklik Keycloak'ın yeniden başlamasını gerektirir. Kısa bir giriş kesintisi olur.

## Geri dönüş

1. compose dosyasındaki üç ölçüm satırını geri alın.
2. Keycloak'ı yeniden başlatın: `docker compose --project-directory /opt/idpass-pass up -d --no-deps keycloak`.
3. Keşif belgesinin 200 yanıtı verdiğini görün.

## Tamamlama kanıtı

Kanıtı IP-B37 görevine yazın:

- Keycloak sürümü ve ölçüm ayarları,
- uyarının ulaşma ve kapanış saatleri,
- uyarı metninin bir örneği,
- geri dönüş adımları.
