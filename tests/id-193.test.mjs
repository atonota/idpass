// ID-193: Kotlin uygulamasında idpass ile oturum açma.
// Test sdk/kotlin/login.kt dosyasını kotlinc ile derler ve java ile çalıştırır.
// Keycloak yerine aynı adresleri sunan yerel bir HTTP sağlayıcısı kullanılır.
// Canlı Keycloak ve gerçek Android cihaz akışı bu testte doğrulanmaz.
// Gereken araçlar: mvn, kotlinc, java, unzip ve Android SDK (ANDROID_HOME).
import {test, before, after} from 'node:test'
import assert from 'node:assert/strict'
import {createServer} from 'node:http'
import {execFile} from 'node:child_process'
import {promisify} from 'node:util'
import {createHash, generateKeyPairSync, randomBytes, sign} from 'node:crypto'
import {mkdtemp, mkdir, readdir, readFile, rm, writeFile, access} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {delimiter, join} from 'node:path'
import {fileURLToPath} from 'node:url'

const calistirKomut = promisify(execFile)
const kok = fileURLToPath(new URL('..', import.meta.url))
const cekirdek = join(kok, 'sdk', 'kotlin', 'login.kt')
const androidBagdastirici = join(kok, 'sdk', 'kotlin', 'login-android.kt')
const istemci = 'kotlin-demo'
const donus = 'https://demo.idpass.test/kotlin/donus'
const uzun = {timeout: 900_000}
const komutAyari = {timeout: 600_000, maxBuffer: 64 * 1024 * 1024}

const nimbus = `<dependency><groupId>com.nimbusds</groupId><artifactId>oauth2-oidc-sdk</artifactId><version>11.20.1</version></dependency>`
const tekBasina = `<exclusions><exclusion><groupId>*</groupId><artifactId>*</artifactId></exclusion></exclusions>`

function pom(ad, bagimliliklar) {
  return `<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>id.idpass.test</groupId>
  <artifactId>${ad}</artifactId>
  <version>1</version>
  <packaging>pom</packaging>
  <repositories>
    <repository><id>google</id><url>https://maven.google.com</url></repository>
  </repositories>
  <dependencies>${bagimliliklar}</dependencies>
</project>
`
}

// Maven bağımlılıkları çözer ve sınıf yolunu döndürür.
async function sinifYolu(klasor, ad, bagimliliklar) {
  await mkdir(klasor, {recursive: true})
  await writeFile(join(klasor, 'pom.xml'), pom(ad, bagimliliklar))
  const cikti = join(klasor, 'cp.txt')
  await calistirKomut('mvn', ['-q', '-B', '-f', join(klasor, 'pom.xml'),
    'org.apache.maven.plugins:maven-dependency-plugin:3.6.1:build-classpath',
    `-Dmdep.outputFile=${cikti}`], komutAyari)
  return (await readFile(cikti, 'utf8')).trim().split(delimiter).filter(Boolean)
}

// Test çalıştırıcısı. Uygulamanın sistem tarayıcısı yerine adresi HTTP ile açar.
// Sağlayıcının döndürdüğü yönlendirme adresini çekirdeğe verir.
const calistirici = `
import id.idpass.sdk.kotlin.GirisHatasi
import id.idpass.sdk.kotlin.GirisIstegi
import id.idpass.sdk.kotlin.IdpassAyar
import id.idpass.sdk.kotlin.IdpassGiris
import id.idpass.sdk.kotlin.YetkiTarayicisi
import java.net.HttpURLConnection
import java.net.URI
import java.util.concurrent.CompletableFuture

fun main(args: Array<String>) {
    val saglayici = args[0]
    val durum = args[1]
    if (durum == "ayar") {
        for (adres in listOf("https:opaque", "https://user@issuer.example", "https://issuer.example?a=1",
                "https://issuer.example#parca")) {
            check(runCatching { IdpassAyar(adres, "demo", "${donus}") }.exceptionOrNull() is IllegalArgumentException)
        }
        check(runCatching {
            IdpassAyar(saglayici, "demo", "https://user@app.example/callback")
        }.exceptionOrNull() is IllegalArgumentException)
        println("AYAR reddedildi")
        return
    }
    var acilan: GirisIstegi? = null
    var tarayiciHatasi = durum == "tarayici"
    val giris = IdpassGiris(
        IdpassAyar(saglayici, "${istemci}", "${donus}"),
        YetkiTarayicisi {
            if (tarayiciHatasi) {
                tarayiciHatasi = false
                throw IllegalStateException("Tarayıcı açılamadı")
            }
            acilan = it
        },
    )
    if (tarayiciHatasi) check(runCatching { giris.baslat() }.exceptionOrNull() is IllegalStateException)
    giris.baslat()
    fun ikinciGirisiDene() {
        check(runCatching { giris.baslat() }.exceptionOrNull() is GirisHatasi)
        println("IKINCI reddedildi")
    }
    if (durum == "bekliyor") ikinciGirisiDene()
    val istek = acilan ?: error("Tarayıcı açılmadı")
    println("YONTEM " + istek.sinamaYontemi)
    val baglanti = istek.adres.toURL().openConnection() as HttpURLConnection
    baglanti.instanceFollowRedirects = false
    val yonlendirme = baglanti.getHeaderField("Location") ?: error("Yönlendirme yok: " + baglanti.responseCode)
    val adres = URI(when (durum) {
        "farkli-state" -> yonlendirme.replace(Regex("state=[^&]*"), "state=baska-istek")
        "farkli-yol" -> yonlendirme.replace("/kotlin/donus", "/kotlin/baska")
        "farkli-iss" -> yonlendirme + "&iss=https://other.example"
        "cift-state" -> yonlendirme + "&state=baska"
        "cift-kod" -> yonlendirme + "&code=baska"
        "cift-iss" -> yonlendirme + "&iss=" + saglayici + "&iss=https://other.example"
        "parca" -> yonlendirme + "#fragment"
        "hata" -> yonlendirme + "&error=access_denied"
        "bos-hata" -> yonlendirme + "&error="
        "cift-hata" -> yonlendirme + "&error=one&error=two"
        else -> yonlendirme + "&iss=" + saglayici
    })
    val deneme = if (durum == "takasta") CompletableFuture.runAsync {
        URI(saglayici + "/bekle").toURL().readText()
        try {
            ikinciGirisiDene()
        } finally {
            URI(saglayici + "/devam").toURL().readText()
        }
    } else null
    try {
        val oturum = giris.tamamla(giris.donusuOku(adres))
        println("OTURUM " + oturum.kullaniciAdi)
    } catch (e: GirisHatasi) {
        println("RED " + e.message)
    }
    deneme?.get()
    if (durum == "takasta" || durum == "farkli-state" || durum == "normal") {
        giris.baslat()
        check(acilan !== istek)
    }
    println("YEREL " + (giris.oturum?.kullanici ?: "yok"))
}
`

// Keycloak adreslerini sunan yerel sağlayıcı.
const kayit = {yetki: [], takas: 0, gecerliPkce: 0, hata: null}
function sifirla() {
  kayit.yetki = []
  kayit.takas = 0
  kayit.gecerliPkce = 0
  kayit.hata = null
}

const {privateKey, publicKey} = generateKeyPairSync('rsa', {modulusLength: 2048})
const baskaAnahtar = generateKeyPairSync('rsa', {modulusLength: 2048}).privateKey
const kid = 'id-193-anahtar'
const b64 = (deger) => Buffer.from(deger).toString('base64url')
function imzala(govde) {
  const ust = b64(JSON.stringify({alg: 'RS256', typ: 'JWT', kid}))
  const yuk = b64(JSON.stringify(govde))
  return `${ust}.${yuk}.${sign('sha256', Buffer.from(`${ust}.${yuk}`), kayit.hata === 'imza' ? baskaAnahtar : privateKey).toString('base64url')}`
}

const kodlar = new Map()
let saglayici
let gecikme
const sunucu = createServer(async (req, res) => {
  const url = new URL(req.url, saglayici)
  const yol = url.pathname.replace('/realms/demo/protocol/openid-connect', '')
  const json = (kod, govde) => {
    res.writeHead(kod, {'content-type': 'application/json'})
    res.end(JSON.stringify(govde))
  }
  if (gecikme && url.pathname === '/realms/demo/bekle') {
    await gecikme.basladi.promise
    return json(200, {})
  }
  if (gecikme && url.pathname === '/realms/demo/devam') {
    gecikme.devam.resolve()
    return json(200, {})
  }
  if (req.method === 'GET' && yol === '/certs') {
    return json(200, {keys: [{...publicKey.export({format: 'jwk'}), kid, alg: 'RS256', use: 'sig'}]})
  }
  if (req.method === 'GET' && yol === '/auth') {
    const p = url.searchParams
    kayit.yetki.push(Object.fromEntries(p))
    if (p.get('client_id') !== istemci || p.get('redirect_uri') !== donus || p.get('response_type') !== 'code' ||
        !p.get('scope')?.split(' ').includes('openid') || p.get('code_challenge_method') !== 'S256' ||
        !p.get('code_challenge') || !p.get('state') || !p.get('nonce')) {
      return json(400, {error: 'invalid_request'})
    }
    const kod = randomBytes(16).toString('base64url')
    kodlar.set(kod, {sinama: p.get('code_challenge'), nonce: p.get('nonce')})
    const hedef = new URL(donus)
    hedef.searchParams.set('code', kod)
    hedef.searchParams.set('state', p.get('state'))
    res.writeHead(302, {location: hedef.href})
    return res.end()
  }
  if (req.method === 'POST' && yol === '/token') {
    kayit.takas++
    let govde = ''
    for await (const parca of req) govde += parca
    const f = new URLSearchParams(govde)
    const bekleyen = kodlar.get(f.get('code'))
    kodlar.delete(f.get('code'))
    const pkce = bekleyen !== undefined &&
      createHash('sha256').update(f.get('code_verifier') ?? '').digest('base64url') === bekleyen.sinama
    if (!pkce || f.get('grant_type') !== 'authorization_code' || f.get('client_id') !== istemci ||
        f.get('redirect_uri') !== donus) {
      return json(400, {error: 'invalid_grant'})
    }
    kayit.gecerliPkce++
    if (gecikme) {
      gecikme.basladi.resolve()
      await gecikme.devam.promise
    }
    const simdi = Math.floor(Date.now() / 1000)
    return json(200, {
      access_token: 'test-erisim',
      token_type: 'Bearer',
      expires_in: 300,
      id_token: imzala({
        iss: kayit.hata === 'sağlayıcı' ? 'https://other.example' : saglayici,
        aud: kayit.hata === 'hedef' ? 'other' : istemci, azp: istemci, typ: 'ID',
        sub: 'demo-kullanici-193', preferred_username: 'demo',
        nonce: kayit.hata === 'nonce' ? 'baska-nonce' : bekleyen.nonce,
        iat: simdi - 600, exp: kayit.hata === 'süre' ? simdi - 300 : simdi + 300,
      }),
    })
  }
  return json(404, {error: 'not_found'})
})

let gecici
let jvmSinifYolu

before(async () => {
  await new Promise((tamam) => sunucu.listen(0, '127.0.0.1', tamam))
  saglayici = `http://127.0.0.1:${sunucu.address().port}/realms/demo`
  gecici = await mkdtemp(join(tmpdir(), 'idpass-id-193-'))
  const bagimliliklar = await sinifYolu(join(gecici, 'jvm'), 'id-193-jvm', nimbus)
  const calistiriciDosyasi = join(gecici, 'Calistirici.kt')
  await writeFile(calistiriciDosyasi, calistirici)
  const paket = join(gecici, 'id-193.jar')
  await calistirKomut('kotlinc', [cekirdek, calistiriciDosyasi, '-cp', bagimliliklar.join(delimiter),
    '-include-runtime', '-d', paket], komutAyari)
  jvmSinifYolu = [paket, ...bagimliliklar].join(delimiter)
}, uzun)

after(async () => {
  await new Promise((tamam) => sunucu.close(tamam))
  if (gecici) await rm(gecici, {recursive: true, force: true})
})

async function kotlinGirisi(durum) {
  const {stdout} = await calistirKomut('java', ['-cp', jvmSinifYolu, 'CalistiriciKt', saglayici, durum],
    {timeout: 120_000})
  return stdout
}

test('ID-193-A: Kotlin uygulaması kayıtlı dönüş adresiyle demo hesabını tanır', uzun, async () => {
  sifirla()
  const cikti = await kotlinGirisi('normal')
  assert.match(cikti, /^YONTEM S256$/m)
  assert.match(cikti, /^OTURUM demo$/m)
  assert.match(cikti, /^YEREL demo-kullanici-193$/m)
  assert.equal(kayit.yetki.length, 1)
  assert.equal(kayit.yetki[0].redirect_uri, donus)
  assert.equal(kayit.yetki[0].code_challenge_method, 'S256')
  assert.equal(kayit.gecerliPkce, 1)
})

test('ID-193-B: Kotlin farklı state değerini reddeder ve yerel oturum oluşmaz', uzun, async () => {
  sifirla()
  const cikti = await kotlinGirisi('farkli-state')
  assert.match(cikti, /^RED Giriş isteği eşleşmedi\.$/m)
  assert.match(cikti, /^YEREL yok$/m)
  assert.doesNotMatch(cikti, /^OTURUM/m)
  assert.equal(kayit.takas, 0)
})

for (const hata of ['nonce', 'imza', 'hedef', 'sağlayıcı', 'süre']) {
  test(`ID-193: Kotlin kimlik yanıtındaki ${hata} hatasını reddeder`, uzun, async () => {
    sifirla()
    kayit.hata = hata
    const cikti = await kotlinGirisi('normal')
    assert.equal(kayit.gecerliPkce, 1)
    assert.match(cikti, /^RED Kimlik yanıtı doğrulanamadı\.$/m)
    assert.match(cikti, /^YEREL yok$/m)
  })
}

for (const durum of ['farkli-yol', 'farkli-iss', 'cift-state', 'cift-kod', 'cift-iss', 'parca', 'hata', 'bos-hata', 'cift-hata']) {
  test(`ID-193: Kotlin hatalı dönüşte kod göndermez (${durum})`, uzun, async () => {
    sifirla()
    const cikti = await kotlinGirisi(durum)
    assert.equal(kayit.takas, 0)
    assert.match(cikti, /^RED /m)
    assert.match(cikti, /^YEREL yok$/m)
  })
}

test('ID-193: Kotlin hatalı sağlayıcı ve dönüş adreslerini reddeder', uzun, async () => {
  assert.match(await kotlinGirisi('ayar'), /^AYAR reddedildi$/m)
})

for (const durum of ['bekliyor', 'takasta', 'tarayici']) {
  test(`ID-193: Kotlin ilk giriş isteğini korur ve hatadan sonra yeniden başlar (${durum})`, uzun, async () => {
    sifirla()
    if (durum === 'takasta') {
      gecikme = {basladi: Promise.withResolvers(), devam: Promise.withResolvers()}
    }
    try {
      const cikti = await kotlinGirisi(durum)
      if (durum !== 'tarayici') assert.match(cikti, /^IKINCI reddedildi$/m)
      assert.match(cikti, /^YEREL demo-kullanici-193$/m)
      assert.equal(kayit.takas, 1)
    } finally {
      gecikme?.basladi.resolve()
      gecikme?.devam.resolve()
      gecikme = undefined
    }
  })
}

// Android bağdaştırıcısı gerçek android.jar ve AppAuth AAR sınıflarıyla derlenir.
test('ID-193: Android bağdaştırıcısı AppAuth Android ile derlenir', uzun, async () => {
  const sdk = process.env.ANDROID_HOME ?? process.env.ANDROID_SDK_ROOT
  assert.ok(sdk, 'ANDROID_HOME veya ANDROID_SDK_ROOT tanımlı olmalı.')
  const platformlar = (await readdir(join(sdk, 'platforms')))
    .filter((ad) => /^android-\d+$/.test(ad))
    .sort((a, b) => Number(b.slice(8)) - Number(a.slice(8)))
  let androidJar
  for (const ad of platformlar) {
    const aday = join(sdk, 'platforms', ad, 'android.jar')
    try {
      await access(aday)
      androidJar = aday
      break
    } catch {}
  }
  assert.ok(androidJar, 'Android SDK içinde android.jar bulunamadı.')

  const klasor = join(gecici, 'android')
  const yollar = await sinifYolu(klasor, 'id-193-android', nimbus +
    `<dependency><groupId>net.openid</groupId><artifactId>appauth</artifactId><version>0.11.1</version><type>aar</type>${tekBasina}</dependency>` +
    `<dependency><groupId>androidx.browser</groupId><artifactId>browser</artifactId><version>1.4.0</version><type>aar</type>${tekBasina}</dependency>` +
    `<dependency><groupId>androidx.annotation</groupId><artifactId>annotation</artifactId><version>1.3.0</version>${tekBasina}</dependency>`)
  assert.ok(yollar.some((yol) => yol.includes('appauth-0.11.1.aar')), 'AppAuth Android çözülemedi.')

  const jarlar = []
  for (const [sira, yol] of yollar.entries()) {
    if (!yol.endsWith('.aar')) {
      jarlar.push(yol)
      continue
    }
    const {stdout} = await calistirKomut('unzip', ['-p', yol, 'classes.jar'],
      {encoding: 'buffer', maxBuffer: 64 * 1024 * 1024})
    const hedef = join(klasor, `aar-${sira}.jar`)
    await writeFile(hedef, stdout)
    jarlar.push(hedef)
  }

  await calistirKomut('kotlinc', [cekirdek, androidBagdastirici, '-no-jdk',
    '-cp', [androidJar, ...jarlar].join(delimiter), '-d', join(klasor, 'siniflar')], komutAyari)
  await access(join(klasor, 'siniflar', 'id', 'idpass', 'sdk', 'kotlin', 'AppAuthTarayici.class'))
})
