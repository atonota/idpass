# Kurum güvenlik raporunu indirme örneği

Bu örnek kurum yöneticisinin güvenlik raporunu dosya olarak indirmesini gösterir.
Örnek sunucuda çalışır. Tarayıcıda çalışmaz.

## Kim indirebilir

Keycloak yöneticinin oturumunu doğrular.
Rapor yalnız şu koşulların hepsi sağlanınca iner:

1. İstekte geçerli bir erişim anahtarı vardır.
2. Anahtar izin verilen uygulamaya aittir.
3. Kullanıcı kendi kurumunun yöneticisidir.
4. Yöneticilik süresi bitmemiştir.

Koşul sağlanmazsa sunucu isteği reddeder.
Anahtar yoksa yanıt 401 olur. Yetki yoksa yanıt 403 olur.
Yönetici başka kurumun adını yazarsa da yanıt 403 olur.

## Raporda ne var

Rapor yalnız yöneticinin kendi kurumunu gösterir.
Her ayar satırında dört bilgi vardır:

1. zaman,
2. işlemi yapan yönetici,
3. sağlayıcı,
4. ayarın adı.

Ayarın değeri raporda yoktur. Örneğin gizli anahtar raporda görünmez.

## Kurulum

Sunucuda `download.mjs` dosyasını şu biçimde bağlayın:

```js
import {OrganizationSecurityReport, KeycloakTokenIntrospection} from '@atonota/idpass/cloud/report'
import {securityReportDownload, serveSecurityReport} from './download.mjs'

const report = new OrganizationSecurityReport({keycloak, tokens, audit, organizationAt, applications: ['panel']})
await serveSecurityReport(securityReportDownload(report), {port: 8787})
```

`keycloak`, `audit` ve `organizationAt` değerlerini kendi kurulumunuz verir.
`tokens` için `KeycloakTokenIntrospection` kullanın.

## İndirme

Yönetici şu adrese kendi erişim anahtarıyla istek gönderir:

`GET /organization/security-report/download?from=2026-12-01T00:00:00Z&to=2026-12-02T00:00:00Z`

Sunucu raporu `guvenlik-raporu-<kurum>-<gün>.json` adlı dosya olarak verir.
