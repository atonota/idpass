# ID-P355 devir notu: giriş kayıtları 25 ay saklanır

Bu not DevOps sorumlusu için yazıldı. Notu bir ajan hazırladı. Ajan canlı sunucuda hiçbir şeyi değiştirmedi. Ajan zamanlanmış iş de kurmadı.

## Karar

Proje sahibi 26 Aralık 2026 Cumartesi günü karar verdi. Giriş kayıtları 25 ay saklanacak.

5651 sayılı kanun giriş kaydında IP adresini ve zamanı ister. Keycloak her giriş olayında IP adresini ve zamanı saklar. Parola, doğrulama kodu ve belirteç olaya girmez. Belirteç, uygulamaya verilen kısa süreli giriş kanıtıdır.

## Değişen ayarlar

Realm dosyası `keycloak.json` şu iki değeri taşır:

| Ayar | Eski değer | Yeni değer |
| --- | --- | --- |
| `eventsExpiration` | 604800 saniye (7 gün) | 65836800 saniye (762 gün) |
| `attributes.adminEventsExpiration` | yok (süresiz) | 65836800 saniye (762 gün) |

762 gün en uzun 25 takvim ayını kapsar. Örneğin 1 Temmuz 2027 ile 1 Ağustos 2029 arası 762 gündür. Bu aralıkta 29 Şubat 2028 de vardır.

Eski realmde yönetim olaylarının süresi yoktu. Keycloak bu olayları hiç silmiyordu. Yeni ayar yönetim olaylarını da 762 gün sonra siler.

Kayıtları yalnız iki hizmet hesabı okur:

- `service-account-idpass-alerts`
- `service-account-idpass-config-admin`

`config-audit.mjs` başka bir hesap, rol ya da grup bu yetkiyi alırsa hata verir.

## Canlıya geçiş adımları

Bu adımları Hüseyin Cengiz uygular. Adımlar yalnız realm ayarını değiştirir. Keycloak yeniden başlatılmaz.

1. PostgreSQL için yeni bir yedek alın. [IP-B62 notundaki](ip-b62-yedek-ve-uyari.md) yolu kullanın.
2. Disk boşluğunu ölçün. Aşağıdaki "Veritabanı büyümesi" bölümünü okuyun.
3. Ana daldaki realm dosyasını denetleyin: `node config-audit.mjs keycloak.json`.
4. Komut "Giriş kayıtları 25 ay saklanıyor." yazmalı. Komut hata yazarsa geçişi durdurun.
5. Canlı realmin bugünkü ayarını bir dosyaya kaydedin. Bu dosya geri dönüş için gerekir.
6. Yönetici hesabıyla `kcadm.sh` aracına girin.
7. Realm adını yazarak şu komutu çalıştırın:

   ```sh
   kcadm.sh update realms/<realm> -s eventsExpiration=65836800 -s 'attributes.adminEventsExpiration=65836800'
   ```

8. Ayarı geri okuyun: `kcadm.sh get realms/<realm> --fields eventsExpiration,attributes`.
9. Okunan realmi bir dosyaya yazın. Sonra `node config-audit.mjs <dosya>` komutunu çalıştırın.
10. Bir deneme hesabıyla giriş yapın. Sonra olayı yönetim ekranında açın.
11. Olayda IP adresi ve zaman görünmeli. Görünmezse 5. adımdaki dosyayla eski ayarı geri yazın.

Keycloak ayar ekranından da aynı değer girilebilir. Ekranın yeri "Realm settings", sonra "Events" sekmesidir. "User events settings" bölümünde süreyi 762 gün yapın. "Admin events settings" bölümünde de aynı süreyi yazın.

## Geri dönüş

Eski değer 604800 saniyedir. Bu değere dönmek kanuna aykırı olur. Proje sahibi yeni karar vermeden dönmeyin.

Eski kayıtlar geri gelmez. Keycloak 7 günden eski kayıtları zaten silmişti. 25 aylık süre geçiş gününden sonra dolmaya başlar.

## Veritabanı büyümesi

Ölçümü bir ajan 26 Aralık 2026 Cumartesi günü yaptı. Ajan yalıtılmış Keycloak 26.8.2 ve PostgreSQL 17 kullandı.

Ajan 3000 olay yazdı. Olayların 1000'i giriş, 1000'i hatalı giriş, 1000'i belirteç yenilemedir. `event_entity` tablosu dizinleriyle birlikte 2555904 bayt tuttu. Bu sonuç olay başına yaklaşık 852 bayttır.

Olayın boyu türüne göre değişir:

| Olay | Ortalama satır boyu |
| --- | --- |
| `LOGIN` | 553 bayt |
| `LOGIN_ERROR` | 346 bayt |
| `REFRESH_TOKEN` | 687 bayt |

Bu sayılara tablo dizinleri dahil değildir. Dizinlerle birlikte olay başına 852 bayt hesaplayın.

Tablo 762 gün dolunca en büyük boyuna ulaşır. Sonra Keycloak eski kayıtları siler. Boyut bundan sonra aşağı yukarı sabit kalır.

| Günlük olay sayısı | 762 gün sonra tablo | Eski 7 günlük tablo |
| --- | --- | --- |
| 1000 | yaklaşık 0,65 GB | yaklaşık 6 MB |
| 10000 | yaklaşık 6,5 GB | yaklaşık 60 MB |
| 100000 | yaklaşık 65 GB | yaklaşık 0,6 GB |

Bu tablo bir varsayımdır. Gerçek sayı canlı sunucudan ölçülmelidir. Her belirteç yenilemesi de bir olay yazar. Bu yüzden olay sayısı giriş sayısından büyük olur.

Canlı sunucudaki günlük olay sayısını şu sorgu verir:

```sql
select count(*) / 7.0 as gunluk_olay
from event_entity
where event_time > (extract(epoch from now()) - 7 * 86400) * 1000;
```

Sonucu 762 ile ve 852 bayt ile çarpın. Örneğin günde 5000 olay yaklaşık 3,2 GB eder. Yedekler de aynı oranda büyür. Yedek alanını da bu sayıya göre ayırın.

## Doğrulanamayan adımlar

- Canlı sunucudaki gerçek giriş sayısı bilinmiyor. Büyüme tablosu varsayımdır.
- Canlı sunucunun disk boşluğu ölçülmedi.
- Ajan `kcadm.sh` komutunu denemedi. Deneme aynı ayarı Keycloak yönetim API'siyle yazdı. Keycloak iki değeri de sakladı.
