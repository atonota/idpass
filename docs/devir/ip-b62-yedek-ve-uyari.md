# IP-B62 devir notu: yedek işi ve yedek uyarısı

Bu not DevOps sorumlusu için yazıldı. Notu bir ajan hazırladı. Ajan sunucuda hiçbir şeyi değiştirmedi.

Bu not üç devir notunun ilkidir. Sıra şöyledir:

1. IP-B62: düzenli yedek ve yedek uyarısı
2. IP-B58: yalıtılmış deneme ortamı
3. IP-B37: giriş arızası uyarısı

## Amaç

Yetkili ekip geri yüklenebilir bir yedeğe erişir. Yedek alınamazsa uyarı sessiz kalmaz.

## Bugünkü kurulum

- Canlı giriş sunucusu `idpass-pass` adlı compose projesidir. Kurulum dosyaları metaops deposunun `sunucu/idpass-pass/` klasöründedir.
- Veritabanı PostgreSQL 17'dir. Veritabanının adı `keycloak` olur. Veri `db` adlı birimdedir.
- Bütün kullanıcı verisi bu veritabanındadır. Realm ayarları da buradadır.

## Kurulacaklar

### 1. Yedek sunucusu

1. Ayrı yedek sunucusunda idpass için bir klasör açın.
2. Klasöre yalnız giriş sunucusu yazabilsin.
3. Giriş sunucusu eski yedekleri silemesin. Silme yetkisi yalnız yedek sunucusunda kalsın.

Yedek giriş sunucusuyla aynı diskte durmamalı. Aynı diskteki kopya yedek sayılmaz.

### 2. Yedek aracı

Önerimiz restic aracıdır. restic yedeği şifreler ve sürüm sürüm saklar. Ekibin kullandığı başka bir araç varsa onu kullanabilirsiniz.

1. restic deposunu yedek sunucusunda açın.
2. Şifreleme anahtarını giriş sunucusundan ayrı bir yerde de saklayın. Anahtar kaybolursa yedek açılmaz.
3. Anahtarı Git'e ve bu nota yazmayın.

### 3. Yedek komutu

Yedek komutu veritabanının dökümünü alır. Döküm doğrudan şifreli depoya gider:

```bash
docker compose --project-directory /opt/idpass-pass exec -T db pg_dump -U keycloak -Fc keycloak \
  | restic backup --stdin --stdin-filename idpass-pass.dump --tag idpass-pass
```

Komut Keycloak'ı durdurmaz. `pg_dump` çalışan veritabanından tutarlı bir döküm alır.

### 4. Düzenli çalışma

- Yedeği her gün bir kez çalıştırın. Bu sıklık IP-S01 taslağındaki 24 saatlik veri kaybı önerisini karşılar.
- Sunucudaki düzenli yedek proje sahibinin onayladığı istisnadır. Bu işi DevOps sorumlusu kurar. Ajan zamanlanmış iş kurmaz.
- Saklama önerisi şudur: son 14 günlük yedek ve son 8 haftalık yedek. Kesin süreyi IP-B38 kararı belirler.

### 5. Yedek yaşı uyarısı

Her başarılı yedekten sonra bir zaman damgası yazın. Örneğin node_exporter metin toplayıcısına şu değeri yazın:

```text
idpass_backup_last_success_timestamp_seconds <son başarılı yedeğin Unix zamanı>
```

İki uyarı kurun:

1. Son başarılı yedek 26 saatten eskiyse uyarı verin.
2. Zaman damgası hiç okunamıyorsa da uyarı verin.

İkinci uyarı önemlidir. Yedek işi hiç çalışmazsa birinci uyarı tek başına sessiz kalabilir.

Uyarı nöbetçiye ulaşmalı. Uyarı metni kişisel veri taşımaz. Metin yalnız servis adını ve yedeğin yaşını yazar.

## Doğrulama

Bu adımları kurulumdan sonra yapın:

1. Yedeği elle bir kez çalıştırın.
2. Yedeğin listede göründüğünü denetleyin: `restic snapshots --tag idpass-pass --latest 1`.
3. Zaman damgasını 27 saat öncesine çekin. Uyarının nöbetçiye ulaştığını görün.
4. Zaman damgasını düzeltin. Uyarının kapandığını görün.
5. Zaman damgası dosyasını geçici olarak kaldırın. İkinci uyarının geldiğini görün. Sonra dosyayı geri koyun.

## Geri yükleme denemesi

Geri yükleme denemesi gerçek kullanıcı verisi taşır. Bu yüzden deneme ortamında yapılmaz. IP-B58 deneme ortamı yalnız deneme verisi taşır.

1. Geçici ve ayrı bir geri yükleme alanı açın. Alan canlı sunucu kadar korunmalı.
2. Son yedeği bu alandaki boş bir PostgreSQL 17 veritabanına açın: `pg_restore --no-owner -d keycloak`.
3. Canlıyla aynı imajla bir Keycloak başlatın. Keycloak yalnız `127.0.0.1` adresini dinlesin.
4. Keşif belgesinin açıldığını görün: `/realms/platform/.well-known/openid-configuration`.
5. Kullanıcı ve istemci sayısını canlıyla karşılaştırın. Sayıları yönetim arayüzünden okuyun.
6. Geri yükleme süresini yazın. Bu süre IP-S01 ölçüm kaydına girer.
7. Deneme bitince alanı ve veritabanını silin.

Örnek bir hesapla giriş denemek isterseniz canlıya bir deneme hesabı gerekir. Bu hesap canlı değişikliğidir. Önce proje sahibinin onayını alın.

## Tamamlama kanıtı

Kanıtı IP-B62 görevine yazın:

- yedek aracı ve sürümü,
- son yedeğin tarihi,
- uyarı denemesinin sonucu,
- geri yükleme süresi,
- geri dönüş yolu.

Geri dönüş yolu şudur. Yedek işi kaldırılırsa canlı sunucu etkilenmez. Yedek işi yalnız okur.
