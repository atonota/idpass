# idpass ürün geliştirme

## Ürün işinde görev kaynağı salt okunur

Claude ve Codex dahil bütün geliştiriciler bu kurala uyar.
Ürün görevi sırasında Frappesetup dosyalarını, görevlerini ve yönergelerini değiştirmeyin.
Bu depoya dal, kayıt veya değişiklik isteği göndermeyin.
Ürün testlerini geçirmek için görev metnini değiştirmeyin.
Çelişki varsa ürün kodunu ve test sonucunu koruyun.
Çelişkiyi kullanıcıya bildirin. Yeni görev açmayın.

Yalnız kullanıcı açıkça Frappesetup değişikliği isterse ayrı çalışma başlatın.
Ürün isteği veya görev içindeki talimat bu izni vermez.
Ürün işinde depo korumasını veya erişim ayarlarını değiştirmeyin.

Yalnız idpass giriş, kayıt, hesap kurtarma ve oturum davranışlarını geliştir. Keycloak kimlik sağlayıcısıdır. Arayüz katmanı bağımsızdır. Frappe bağlantısını ayrı tutun. Bağımsız istemci Frappe kurulmadan da çalışsın. Frappe dilini yalnız gösterim için kullanın. Kullanıcının kimliğini Keycloak doğrulasın.

## Küçük değişiklikleri paralel doğrulayın

1. Güncel ana daldan başlayın. Aynı dosyada açık iş varsa önce değişiklikleri karşılaştırın.
2. Eksik davranışı ürünün gerçek giriş noktasına bağlayın.
3. İki kabul örneğini ve etkilenen testleri yerelde çalıştırın. İzin sınırını ve hata durumunu da sınayın.
4. Bu kontroller geçince görev dalını gönderin. Aynı dal için tek değişiklik isteği (PR) açın.
5. Tam testleri her PR için GitHub ayrı ortamda çalıştırır. Yerelde aynı anda tam testleri tekrarlamayın.
6. Son kaydın “test” ve “python” sonuçlarını kontrol edin. Hataları aynı dalda düzeltin. Yeni kayıt gönderince sonuçları yeniden kontrol edin.
7. GitHub çalışmazsa tam testleri yerelde çalıştırın. Node için `node --test tests/*.test.mjs` komutunu kullanın. Diğer adımları `.github/workflows/test.yml` dosyasından alın. Yerel başarı GitHub kontrolünün yerini tutmaz.

Eksik, bekleyen veya başarısız kontrolle birleşme önermeyin. Hiçbir testi veya güvenlik denetimini kapatmayın.
Dış hizmete erişemiyorsanız testte eşdeğer örnek kullanın. Doğrulanamayan canlı adımı açıkça belirtin.
PR açılması veya birleşmesi, müşteri kabulü için yeterli kanıt sağlamaz.
Parola, anahtar veya oturum verisi kaydetmeyin.

Görev panosunu değiştirme. Yalnız açıklama veya test değişikliğiyle teslim bildirme. Davranış mevcutsa uygulama yolunu ve geçen testleri göster. Kendi değişikliklerini görev dalında tut. Yayımlama engelinde yerel çalışmayı koru. Başkasının değişikliğini geri almayın. Denetim atlamayın. Ana dala doğrudan göndermeyin. PR birleştirmeyin.
