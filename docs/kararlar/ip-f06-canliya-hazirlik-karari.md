# IP-F06 kararı: canlıya hazırlık

Bu belge IP-F06 görevinin karar belgesidir. Plane'deki görev ID-P352'dir. Belgeyi bir ajan 25 Aralık 2026 Cuma günü hazırladı.

Kararı ürün sahibi ve DevOps sorumlusu birlikte verir. Ajan kararı vermez. Ajan yalnız kanıtları ve açık konuları toplar.

## Kural

Görevin kuralı şudur: Eksik kanıt, başarısız sonuç ya da açık hata varsa "hazır" denmez.

Bu belge kanıtları son sürümle karşılaştırır. Son sürüm 0.1.0'dır. Sürüm 25 Aralık 2026 Cuma günü yayımlandı: https://github.com/atonota/idpass/releases/tag/v0.1.0

## Ajanın önerisi

Ajanın önerisi şudur: **Bugün hazır değil.**

Neden? Kanıtların çoğu deneme ortamında ve 0.1.0 sürümüyle alındı. Canlı sunucu ise eski bir sürümle çalışıyor. Ayrıca müşteri paneli ve ücretli ödeme canlıda yok. "Mutlaka kapanmalı" bölümünde yedi konu vardı. Biri kapandı. Kalan altı konu kapanınca öneri "hazır" olur.

## Kanıt özeti

Yayına hazırlık listesinde 140 madde var. 139 madde 25 Aralık 2026 Cuma günü tamamlandı. Kalan tek madde bu karardır.

| Konu | Kanıt | Nerede alındı | Sonuç |
| --- | --- | --- | --- |
| Kod görevleri | 114 kod görevi ana dalda | GitHub CI | Geçti |
| Sürüm | v0.1.0 iki kez üretildi, iki özet aynı. İndirilen özet de aynı. | Mac ve b3d | Geçti |
| Sürüm adayı kurulumu (IP-B58) | Frappe 16.56.0, idpass_cloud 0.1.0 ve Keycloak 26.8.2 birlikte kuruldu. Kayıt, e-posta onayı, Frappe oturumu ve panel çalıştı. Yedi adımın yedisi geçti. | b3d, yalıtılmış Docker ağı | Geçti |
| Yük (IP-S01) | Saniyede 10 giriş 10 dakika sürdü, hata yok. 50 eşzamanlı giriş, saniyede 124 giriş, hata yok. | b3d deneme ortamı | Geçti |
| Kurtarma (IP-S01) | Veritabanı geri yüklemesi 3,1 saniye sürdü. 52 hesabın 52'si geldi. | b3d deneme ortamı | Geçti |
| Yedek (IP-B62) | Ürün sahibine göre yedek Press tarafında kurulu. | Ajan görmedi | Ajan doğrulamadı |
| Arıza uyarısı (IP-B37) | Hata oranı ve erişim uyarısı nöbetçi adresine ulaştı ve kapandı. | b3d deneme ortamı | Geçti |
| Olay provası (IP-B63) | E-posta arızası ve şüpheli dışa aktarım prova edildi. | b3d deneme ortamı | Geçti |
| Ücretli yol (IP-F04) | Teklif, onay, Stripe deneme ödemesi, fatura ve iptal 20 adımın 20'sini geçti. | Mac, Stripe deneme modu | Geçti |
| Paddle ile ücretli yol (ID-P356) | Teklif, onay, ödeme, fatura, iade ve iptal 20 adımın 20'sini geçti. Sahte imzalı bildirim reddedildi. | Testler, Paddle deneme yanıtlarının sahte kopyasıyla | Gerçek Paddle hesabıyla denenmedi |
| Ödeme dökümü, belge, iade (IP-U07, IP-U09, IP-U12) | Tek tahsilat, belge yetkisi ve tek iade doğrulandı. | Mac, Stripe deneme modu | Gerçek parayla denenmedi |
| Gerçek telefonlar (IP-F02, IP-F03, IP-F05) | Ekip iPhone ve Android'de denedi. İki site hatası bulundu ve düzeltildi. | Gerçek cihaz | Geçti |
| Kararlar (IP-S01, IP-E11, IP-B38, IP-B63, IP-U01) | Değerler belgelere yazıldı. Bazı değerleri D-10 gereği ajan seçti. | Belge | PR'lar birleşmeyi bekliyor |

## Mutlaka kapanmalı

Bu konular kapanmadan "hazır" denmemeli.

1. **Canlı sunucu eski sürümde.** Canlı imaj `idpass-pass:10eef6d-eposta-dil` imajıdır. Bu imaj 0.1.0 değildir. Bütün sürüm kanıtları 0.1.0 ile alındı. 0.1.0 canlıya kurulmalı. Ana dal yönetim ekranı için `IDPASS_ADMIN_NETWORKS` ayarını ister. Bu ayar önce Tailscale ağına göre yazılmalı. Sorumlu: DevOps sorumlusu.
2. **Müşteri paneli canlıda yok.** Frappe paneli yalnız denemelerde kuruldu. Müşteri canlıda teklif alamaz ve ödeme yapamaz. Panel için bir adres ve bir kurulum gerekir. Sorumlu: DevOps sorumlusu.
3. **Canlı ödeme kapalı.** Stripe Türkiye'deki şirketlere canlı hesap açmıyor. Bu yüzden canlı ödemeyi Paddle alacak. Paddle kayıtlı satıcıdır. Yani satışı müşteriye Paddle yapar. Paddle satış vergisini kendisi hesaplar ve öder. Panel bugün yalnız Paddle deneme anahtarını kabul eder. Canlı Paddle anahtarı ayrı bir onay ve kod değişikliği ister. Stripe kodu silinmedi. Sorumlu: ürün sahibi ve DevOps sorumlusu.
4. **Site kararlarla çelişiyordu. Bu konu kapandı.** Güven merkezi artık IP-S01 hedeflerini yazar: en az %99,5 çalışma oranı, en çok 4 saat kurtarma, en çok 24 saat veri kaybı. Sertifika, dış denetim raporu, yanıt süresi ve gece gündüz telefon sözleri kalktı. Değişiklik https://github.com/atonota/idpass.dev/pull/8 ile 25 Aralık 2026 Cuma günü yayına girdi. Canlı sitede denetlendi.
5. **Karar PR'ları birleşti. Bu konu kapandı.** IP-S01 (#385), IP-E11 (#386), IP-B38 (#387), IP-B63 (#388), IP-U01 (#392) ve ücretli yol (#391) 26 Aralık 2026 Cumartesi günü ana dalda.
6. **Gerçek nöbetçi kanalı yok.** Deneme ortamında uyarı deneme posta kutusuna gider. Canlı uyarı gece de görülen bir kanala gitmeli. Örneğin telefon bildirimi olabilir. Sorumlu: DevOps sorumlusu.
7. **E-posta sınırı.** Resend'in ücretsiz planı günde 100 e-posta gönderir. Her kayıt bir e-posta ister. Televizyon reklamından sonra bu sınır ilk saatte dolabilir. Plan yükseltilmeli. Sorumlu: ürün sahibi.

## Bilinçli kabul edilebilecek riskler

Bu konular "hazır" kararını tek başına engellemez. Ama karar verenler bunları bilerek kabul etmeli.

- **Tek sunucu.** Giriş servisi tek bir Keycloak kopyasıdır. Sunucu düşerse kimse giremez. IP-S01 bu yüzden %99,5 çalışma oranı seçti.
- **Yedeği ajan görmedi.** Yedeğin Press tarafında olduğunu ürün sahibi söyledi. Bir geri yükleme denemesi canlı yedekle yapılmalı.
- **Ödeme, belge ve iade gerçek parayla denenmedi.** İlk gerçek satış yakından izlenmeli.
- **Paddle ödeme dökümü yok.** Sistem yöneticisinin ödeme dökümü ucu yalnız Stripe kayıtlarını okur. Paddle ödemesi için Paddle'ın kendi raporu kullanılır.
- **Tam iade hakkı kapatmıyor.** Tam iadeden sonra ek hizmet hakkı bugün açık kalır. Bu kuralı ürün sahibi belirler.
- **Bir yönetim isteği 401 verdi.** Olay provasında bir istemcinin yönetim isteği reddedildi. Nedeni incelenmedi. Kullanıcıyı etkilemez ama yönetim otomasyonunu etkileyebilir.
- **Barındırma şirketinin adı sitede yok.** Sitenin bir kuralı bu adı yasaklar. Alt veri işleyen listesi bu yüzden "Almanya'daki veri merkezi işletmecisi" yazar.

## Geri dönüş kanıtı

- **Giriş sunucusu:** Eski imaj sunucuda durur. `IDPASS_REV` değeri eskiye çevrilip yalnız Keycloak yeniden açılır. Adımlar metaops deposunda `sunucu/idpass-pass/README.md` dosyasındadır.
- **Veritabanı:** Geri yükleme deneme ortamında 3,1 saniye sürdü. Canlı yedekle denenmedi.
- **Site:** Her yayın bir commit'tir. Eski commit yeniden yayımlanabilir.
- **Paket:** Müşteri paketi `npm uninstall @atonota/idpass` ile kaldırır.

## Karar kaydı

Bu tabloyu ürün sahibi ve DevOps sorumlusu doldurur.

| Karar | Seçenek | Karar veren | Tarih | Not |
| --- | --- | --- | --- | --- |
| Canlıya hazır mı? | Hazır | Ürün sahibi | 26 Aralık 2026 Cumartesi | Ürün sahibi "idpass canlıya çıkacak mı?" sorusuna "Evet." dedi. |
| Canlıya hazır mı? | Hazır ya da hazır değil | DevOps sorumlusu | | |
| Kabul edilen riskler | Yukarıdaki liste | Ürün sahibi | | |
| Canlıya çıkış tarihi | | Ürün sahibi | | |

## Ürün sahibinin kararından sonra kalan adımlar

Ürün sahibi 26 Aralık 2026 Cumartesi günü canlıya çıkışı onayladı. DevOps sorumlusunun satırı henüz boş. Canlıya çıkıştan önce şu adımlar yapılır:

1. DevOps sorumlusu 0.1.0 sürümünü canlı sunucuya kurar. Önce `IDPASS_ADMIN_NETWORKS` ayarını Tailscale ağına göre yazar. Bu adım 1. konuyu kapatır.
2. DevOps sorumlusu müşteri panelini canlıda kurar. Panelin adresini de açar. Bu adım 2. konuyu kapatır.
3. Ürün sahibi Paddle'da canlı satıcı hesabı açar. Paddle panelin alan adını onaylamalıdır.
4. Ürün sahibi canlı Paddle anahtarını kabul eden kod değişikliğini ayrıca onaylar. Geliştirici bu değişikliği ayrı bir işte yapar.
5. Ürün sahibi üç değeri DevOps sorumlusuna güvenli yoldan verir. Bunlar API anahtarı, istemci anahtarı ve bildirim sırrıdır.
6. DevOps sorumlusu bu değerleri sunucu ayarına girer. Ayar adları `idpass_paddle_api_key`, `idpass_paddle_client_token` ve `idpass_paddle_webhook_secret` olur.
7. DevOps sorumlusu `idpass_payment_provider` ayarını `paddle` yapar. Bu ayar yoksa panel Stripe kullanır.
8. DevOps sorumlusu Paddle'da bildirim adresini yazar. Adres `/api/method/idpass_cloud.payments.paddle_webhook` yoludur. Paddle'ın ödeme sayfası adresi `/idpass-pay` olur. 3. adımdan 8. adıma kadar olan işler 3. konuyu kapatır.
9. DevOps sorumlusu canlı uyarıları gece de görülen bir kanala bağlar. Bu adım 6. konuyu kapatır.
10. Ürün sahibi Resend planını yükseltir. Bu adım 7. konuyu kapatır.
11. DevOps sorumlusu karar kaydındaki kendi satırını doldurur.

