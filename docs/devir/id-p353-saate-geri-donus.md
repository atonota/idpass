# ID-P353 devir notu: belirli bir saate geri dönüş

Bu not DevOps sorumlusu için yazıldı. Notu bir ajan hazırladı. Ajan canlı sunucuda hiçbir şeyi değiştirmedi. Ajan zamanlanmış iş de kurmadı.

Bu not [IP-B62 yedek notunu](ip-b62-yedek-ve-uyari.md) tamamlar. IP-B62 günde bir döküm alır. Bu not veri kaybını en çok 1 saate indirir.

## Amaç

Keycloak verisi PostgreSQL veritabanında durur. Günlük döküm en çok 24 saatlik veri kaybına izin verir. Hedef en çok 1 saatlik veri kaybıdır.

Bu yüzden PostgreSQL her işlemi WAL dosyalarına yazar. WAL, veritabanının değişiklik günlüğüdür. Her dolan WAL dosyası şifrelenip arşive gider. Temel yedek ve arşiv birlikte veritabanını istenen saate döndürür.

## Ürün parçaları

Bütün işleri `point-in-time.mjs` dosyası yapar. Dosyanın dört komutu vardır:

1. `ship` komutu biten WAL dosyalarını şifreler ve arşive taşır.
2. `base` komutu temel yedeği şifreler ve arşive yazar.
3. `restore` komutu arşivden yalıtılmış bir kopyayı istenen saate döndürür.
4. `trial` komutu yerel denemeyi uydurma hesaplarla çalıştırır.

Arşiv AES-256-GCM ile şifrelenir. Dosya adı ve kapanma saati de doğrulanır. Değiştirilmiş bir dosya açılmaz.

## Kurulacaklar

### 1. Anahtar

1. 32 baytlık bir anahtar üretin: `head -c 32 /dev/urandom > idpass-wal.key`.
2. Dosyanın iznini kısın: `chmod 600 idpass-wal.key`.
3. Anahtarın bir kopyasını giriş sunucusundan ayrı bir yerde saklayın. Anahtar kaybolursa arşiv açılmaz.
4. Anahtarı Git'e ve bu nota yazmayın.

IP-B62 için açılan restic anahtarını burada kullanmayın. İki anahtar ayrı olsun.

### 2. Arşiv klasörü

1. Yedek sunucusunda `idpass-wal` adlı bir klasör açın.
2. Klasörü giriş sunucusuna bağlayın. Örneğin NFS ya da SSHFS kullanın.
3. Giriş sunucusu klasöre yalnız yeni dosya yazabilsin. Eski dosyaları yalnız yedek sunucusu silsin.

Arşiv giriş sunucusuyla aynı diskte durmamalı. Aynı diskteki kopya yedek sayılmaz.

### 3. PostgreSQL ayarları

metaops deposunda `sunucu/idpass-pass/compose.yaml` dosyasını açın. `db` servisine iki şey ekleyin.

Önce bir bekleme klasörü ekleyin. PostgreSQL WAL dosyalarını önce bu klasöre yazar:

```yaml
volumes:
  - wal-spool:/spool
```

Sonra PostgreSQL komutunu şöyle değiştirin:

```yaml
command:
  - postgres
  - -c
  - wal_level=replica
  - -c
  - archive_mode=on
  - -c
  - archive_timeout=300
  - -c
  - archive_command=test ! -f /spool/%f && cp %p /spool/.%f.tmp && mv /spool/.%f.tmp /spool/%f
```

`archive_timeout=300` ayarı her 5 dakikada bir WAL dosyasını kapatır. Böylece kayıp en çok birkaç dakika olur. Hedef 1 saattir.

`/spool` klasörünün sahibi `postgres` kullanıcısı olmalıdır. PostgreSQL 17 Alpine imajında bu kullanıcının numarası 70'tir.

`archive_mode` ayarı yalnız yeniden başlatmada etkin olur. Bu yüzden veritabanı kısa süre durur. Yeniden başlatmayı proje sahibinin onayıyla, sessiz bir saatte yapın.

### 4. Arşiv servisi

Aynı compose dosyasına sürekli çalışan bir servis ekleyin. Bu servis zamanlanmış iş değildir. Servis bekleme klasörünü 10 saniyede bir okur.

```yaml
wal-ship:
  image: node:24-alpine
  restart: unless-stopped
  user: "70:70"
  working_dir: /idpass
  command: ["node", "point-in-time.mjs", "ship", "/spool", "/archive", "--follow"]
  environment:
    IDPASS_BACKUP_KEY_FILE: /run/secrets/idpass-wal-key
  secrets:
    - idpass-wal-key
  volumes:
    - wal-spool:/spool
    - /mnt/idpass-wal:/archive
    - /opt/idpass/kod:/idpass:ro
```

`/opt/idpass/kod` klasörüne idpass deposunun canlıdaki commit'ini koyun. `/mnt/idpass-wal` yolu 2. adımda bağlanan arşiv klasörüdür.

Servis arşive yazdığı dosyayı bekleme klasöründen siler. Arşiv yazılamazsa dosya bekleme klasöründe kalır. Servis sonraki turda yeniden dener.

### 5. Temel yedek

Temel yedek veritabanının tam kopyasıdır. Geri dönüş en yakın eski temel yedekten başlar. İlk temel yedeği 3. ve 4. adımdan hemen sonra alın.

```bash
docker compose --project-directory /opt/idpass-pass exec -T db \
  pg_basebackup -U keycloak -D - -Ft -X none -c fast \
  | IDPASS_BACKUP_KEY_FILE=/run/secrets/idpass-wal-key node /opt/idpass/kod/point-in-time.mjs base /mnt/idpass-wal
```

Komut Keycloak'ı durdurmaz. Komut temel yedeğin adını ve başladığı WAL dosyasını yazar.

Temel yedeği haftada bir alın. Sık temel yedek, geri dönüşü kısaltır. Düzenli çalışmayı proje sahibinin onayıyla DevOps sorumlusu kurar.

### 6. Saklama

WAL dosyaları temel yedeklerle birlikte saklanır. En eski temel yedeğin WAL dosyalarını silmeyin. Örneğin son 4 temel yedeği saklayın. En eski temel yedekten önceki WAL dosyalarını silebilirsiniz. Kesin süreyi IP-B38 kararı belirler.

### 7. Uyarılar

İki uyarı kurun:

1. Son arşivlenen WAL dosyası 1 saatten eskiyse uyarı verin. Değeri `pg_stat_archiver` tablosundaki `last_archived_time` sütunu verir.
2. Bekleme klasöründe 20'den çok dosya birikirse uyarı verin. Bu durumda arşiv servisi çalışmıyordur.

Uyarı metni kişisel veri taşımaz. Metin yalnız servis adını ve gecikmeyi yazar.

## Geri dönüş denemesi

Deneme canlı sunucuya dokunmaz. Deneme kendi iç ağında yeni bir PostgreSQL ve Keycloak açar. Bu ağ dışarıya kapalıdır.

1. Arşivi geri yükleme alanına bağlayın. Alan canlı sunucu kadar korunmalı.
2. Dönmek istediğiniz saati seçin. Saati UTC ile yazın. Örneğin `2026-12-26T09:00:00Z` yazın.
3. Örnek hesapla giriş denenecekse hesap bilgisini bir dosyaya yazın. Dosya biçimi `[{"username": "...", "password": "..."}]` olur. Dosyayı denemeden sonra silin.
4. Denemeyi çalıştırın:

```bash
IDPASS_BACKUP_KEY_FILE=/run/secrets/idpass-wal-key \
IDPASS_SAMPLE_ACCOUNTS_FILE=/root/ornek-hesap.json \
IDPASS_KEYCLOAK_IMAGE=idpass-pass:<sürüm> \
node point-in-time.mjs restore /mnt/idpass-wal 2026-12-26T09:00:00Z
```

5. Sonuçta `"ok":true` yazmalı. `accounts` listesi her hesabın giriş sonucunu verir. `page` girişin olduğunu gösterir. `rejected` girişin reddedildiğini gösterir.
6. `durationMs` değerini IP-S01 ölçüm kaydına yazın. Bu değer geri dönüş süresidir.

Deneme bitince açtığı sunucuları ve ağı kendisi siler.

Canlıda örnek hesap açmak canlı değişikliğidir. Önce proje sahibinin onayını alın.

### Hata durumları

Arşivde bir WAL dosyası eksikse geri dönüş hiç başlamaz. Sonuç şöyle olur:

```json
{"ok":false,"reason":"wal-missing","message":"Arşivde eksik WAL parçası var: 000000010000000000000003. Geri dönüş durdu.","missing":["000000010000000000000003"]}
```

Sonuçtaki `reason` değeri hatanın nedenini söyler:

- `no-base` değeri gelirse seçilen saatten önce temel yedek yoktur.
- `archive-short` değeri gelirse arşiv seçilen saate ulaşmıyor.
- `archive-damaged` değeri gelirse anahtar yanlıştır ya da dosya bozuktur.
- `target-not-reached` değeri gelirse PostgreSQL hedef saate varmadan durmuştur.
- `database-failed` ya da `keycloak-failed` değeri gelirse sunucu açılmamıştır.

Hata gelirse arşivi düzeltmeden gerçek geri dönüşe geçmeyin.

## Gerçek geri dönüş

Gerçek geri dönüş canlı veriyi değiştirir. Önce proje sahibinin onayını alın. Önce aynı saatle denemeyi yapın ve `"ok":true` sonucunu görün.

1. Keycloak servisini durdurun.
2. Eski veritabanı birimini silmeyin. Birimi yeni bir adla saklayın.
3. Yeni ve boş bir veritabanı birimi açın.
4. Temel yedeği bu birime açın. Temel yedeği `point-in-time.mjs` dosyasındaki `WalArchive.open` yöntemi çözer.
5. Birime `recovery.signal` dosyasını koyun.
6. PostgreSQL'i şu ayarlarla başlatın: `restore_command`, `recovery_target_time` ve `recovery_target_action=promote`.
7. PostgreSQL kurtarmayı bitirince Keycloak'ı başlatın.
8. Örnek hesapla giriş yapın.

Deneme komutu 4. adımdan 7. adıma kadar aynı işi yalıtılmış ortamda yapar. Komutun kullandığı ayarlar `RECOVERY_SCRIPT` sabitindedir.

## Yerel deneme

Ajan yerel denemeyi Colima üzerinde çalıştırdı. Komut şudur: `node point-in-time.mjs trial`. Deneme PostgreSQL 17 Alpine ve `idpass-keycloak:trial` imajını kullandı.

Deneme 26 Aralık 2026 Cumartesi günü iki sonuç verdi:

1. ID-P353-A geçti. Hedef saatten önce açılan hesap giriş yaptı. Sonra açılan hesap reddedildi.
2. ID-P353-B geçti. Arşivden bir WAL dosyası silindi. Geri dönüş `wal-missing` hatasıyla durdu.

## Tamamlama kanıtı

Kanıtı ID-P353 görevine yazın:

- ilk temel yedeğin tarihi,
- `last_archived_time` değeri,
- geri dönüş denemesinin sonucu ve süresi,
- uyarı denemesinin sonucu.

Geri alma yolu şudur. `archive_mode=off` yapın ve veritabanını yeniden başlatın. Sonra `wal-ship` servisini kaldırın. Canlı veri bundan etkilenmez.
