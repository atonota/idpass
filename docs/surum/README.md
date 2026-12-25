# Sürüm rehberi

Bu rehber idpass sürümünün nasıl üretildiğini ve yayımlandığını anlatır.

## Kim ne yapar?

- Ajan sürüm notunu ve sürüm betiğini hazırlar. Ajan sürümü yayımlamaz.
- Proje sahibi yayım için açık onay verir.
- DevOps sorumlusu onaydan sonra etiketi ve sürüm sayfasını açar.

## Sürüm notu

Her sürümün bir notu olur. Not `docs/surum/<sürüm>.md` dosyasıdır. Örneğin `docs/surum/0.1.0.md` dosyası vardır.

Not yoksa sürüm betiği durur. Bu kural notsuz sürümü önler.

## Sürümü yayımlama adımları

Bu adımları proje sahibinin onayından sonra DevOps sorumlusu yapar:

1. Ana dalı güncelleyin: `git switch main && git pull`.
2. Testleri koşun: `node --test tests/*.test.mjs`. Bütün testler geçmelidir.
3. Dosyaları üretin: `node scripts/release.mjs /tmp/idpass-0.1.0`.
4. Betiğin yazdığı özeti not edin.
5. Etiketi açın: `git tag -a v0.1.0 -m "idpass 0.1.0"`.
6. Etiketi gönderin: `git push origin v0.1.0`.
7. Sürüm sayfasını açın: `gh release create v0.1.0 /tmp/idpass-0.1.0/* --notes-file docs/surum/0.1.0.md --title "idpass 0.1.0"`.

## Yayımı doğrulama

Yayımdan sonra boş bir klasörde şu adımları yapın:

1. Dosyaları indirin: `gh release download v0.1.0 -R atonota/idpass`.
2. Özeti denetleyin: `shasum -a 256 -c SHA256SUMS`. Sonuç "OK" olmalıdır.
3. İndirilen özeti 4. adımdaki özetle karşılaştırın. İki özet aynı olmalıdır.
4. Paketi kurun: `npm install ./atonota-idpass-0.1.0.tgz --legacy-peer-deps`.

## Geri alma

Yanlış dosya yayımlanırsa sürüm sayfasını silin: `gh release delete v0.1.0 -R atonota/idpass`.

Etiketi de silin: `git push origin :refs/tags/v0.1.0`. Sonra düzeltilmiş commit'ten yeni sürüm numarası verin. Aynı numarayı başka dosyayla yeniden yayımlamayın.
