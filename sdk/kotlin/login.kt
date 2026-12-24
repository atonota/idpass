// idpass Kotlin girişi (ID-193).
//
// Bu dosya Android ve JVM için ortak çekirdektir. Android kütüphanesine bağlı değildir.
// Gereken kütüphane: com.nimbusds:oauth2-oidc-sdk:11.20.1
// Android tarafı: net.openid:appauth:0.11.1 ile login-android.kt
//
// Akış:
// 1. baslat() state, nonce ve S256 PKCE değerlerini üretir.
// 2. Enjekte edilen YetkiTarayicisi sistem tarayıcısını açar.
// 3. tamamla() önce state değerini denetler.
// 4. Kod, Keycloak belirteç adresinde PKCE ile değiştirilir.
// 5. Kimlik belirtecini IDTokenValidator doğrular.
//    İmza, sağlayıcı, hedef, süre ve nonce denetlenir.
// 6. Bütün denetimler geçerse yerel oturum oluşur.
//
// tamamla() ağ çağrısı yapar. Android'de ana iş parçacığında çağırmayın.
// Parola toplanmaz. Belirteç ve kod diske yazılmaz.

package id.idpass.sdk.kotlin

import com.nimbusds.jose.JOSEException
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.proc.BadJOSEException
import com.nimbusds.jose.util.DefaultResourceRetriever
import com.nimbusds.jwt.JWT
import com.nimbusds.oauth2.sdk.AuthorizationCode
import com.nimbusds.oauth2.sdk.AuthorizationCodeGrant
import com.nimbusds.oauth2.sdk.ParseException
import com.nimbusds.oauth2.sdk.ResponseType
import com.nimbusds.oauth2.sdk.Scope
import com.nimbusds.oauth2.sdk.TokenRequest
import com.nimbusds.oauth2.sdk.id.ClientID
import com.nimbusds.oauth2.sdk.id.Issuer
import com.nimbusds.oauth2.sdk.id.State
import com.nimbusds.oauth2.sdk.pkce.CodeChallenge
import com.nimbusds.oauth2.sdk.pkce.CodeChallengeMethod
import com.nimbusds.oauth2.sdk.pkce.CodeVerifier
import com.nimbusds.oauth2.sdk.util.URLUtils
import com.nimbusds.openid.connect.sdk.AuthenticationRequest
import com.nimbusds.openid.connect.sdk.Nonce
import com.nimbusds.openid.connect.sdk.OIDCTokenResponse
import com.nimbusds.openid.connect.sdk.OIDCTokenResponseParser
import com.nimbusds.openid.connect.sdk.validators.IDTokenValidator
import java.io.IOException
import java.net.URI
import java.nio.charset.StandardCharsets.UTF_8
import java.security.MessageDigest

/** Giriş reddedildiğinde atılır. Mesaj kod, belirteç veya state içermez. */
class GirisHatasi(mesaj: String) : Exception(mesaj)

/**
 * Keycloak alanı ve kayıtlı uygulama bilgisi.
 * Dönüş adresi doğrulanmış https bağlantısı (Android App Link) olmalı.
 */
class IdpassAyar(saglayiciAdresi: String, val istemciKimligi: String, donus: String) {
    val saglayici: URI = URI(saglayiciAdresi.trimEnd('/'))
    val donusAdresi: URI = URI(donus)
    val girisAdresi: URI = URI("$saglayici/protocol/openid-connect/auth")
    val belirtecAdresi: URI = URI("$saglayici/protocol/openid-connect/token")
    val anahtarAdresi: URI = URI("$saglayici/protocol/openid-connect/certs")

    init {
        require(istemciKimligi.isNotBlank()) { "Uygulama kimliği boş olamaz." }
        require(
            donusAdresi.scheme == "https" && !donusAdresi.host.isNullOrEmpty() &&
                donusAdresi.rawUserInfo == null && donusAdresi.rawQuery == null && donusAdresi.rawFragment == null,
        ) { "Dönüş adresi doğrulanmış https bağlantısı olmalı." }
        require(guvenliSaglayici(saglayici)) { "Sağlayıcı adresi https olmalı." }
    }

    // Yerel geliştirme için yalnız bu makinedeki http adresine izin verilir.
    private fun guvenliSaglayici(adres: URI): Boolean =
        !adres.host.isNullOrEmpty() && adres.rawUserInfo == null &&
            adres.rawQuery == null && adres.rawFragment == null &&
            (adres.scheme == "https" ||
                (adres.scheme == "http" && adres.host in setOf("127.0.0.1", "localhost", "[::1]")))
}

/**
 * Tarayıcıya gönderilecek tek kullanımlık giriş isteği.
 * Kod doğrulayıcı yalnız bellekte durur. Bu yüzden data class değildir.
 */
class GirisIstegi internal constructor(
    val ayar: IdpassAyar,
    val state: String,
    val nonce: String,
    val kodDogrulayici: String,
    val kodSinamasi: String,
    val adres: URI,
) {
    val sinamaYontemi: String = CodeChallengeMethod.S256.value
}

/** Tarayıcıdan dönen yanıt. Kod içerdiği için data class değildir. */
class Donus(
    val state: String?,
    val kod: String?,
    val hata: String? = null,
    val saglayici: String? = null,
)

/** Doğrulanmış yerel kullanıcı oturumu. */
data class Oturum(val kullanici: String, val kullaniciAdi: String?)

/**
 * Giriş isteğini sistem tarayıcısında açar.
 * Android'de AppAuthTarayici bu görevi yapar.
 */
fun interface YetkiTarayicisi {
    fun ac(istek: GirisIstegi)
}

class IdpassGiris(
    private val ayar: IdpassAyar,
    private val tarayici: YetkiTarayicisi,
    private val zamanAsimiMs: Int = 10_000,
) {
    private var bekleyen: GirisIstegi? = null
    private var takasSuruyor = false

    @Volatile
    var oturum: Oturum? = null
        private set

    private val dogrulayici: IDTokenValidator by lazy {
        IDTokenValidator(
            Issuer(ayar.saglayici.toString()),
            ClientID(ayar.istemciKimligi),
            JWSAlgorithm.RS256,
            ayar.anahtarAdresi.toURL(),
            DefaultResourceRetriever(zamanAsimiMs, zamanAsimiMs),
        )
    }

    /** Yeni giriş isteği üretir ve sistem tarayıcısını açtırır. */
    fun baslat() {
        val istek = synchronized(this) {
            if (bekleyen != null || takasSuruyor) throw GirisHatasi("Giriş işlemi sürüyor.")
            yeniIstek().also { bekleyen = it }
        }
        try {
            tarayici.ac(istek)
        } catch (hata: Throwable) {
            synchronized(this) {
                if (bekleyen === istek) bekleyen = null
            }
            throw hata
        }
    }

    private fun yeniIstek(): GirisIstegi {
        val state = State()
        val nonce = Nonce()
        val dogrulayiciKod = CodeVerifier()
        val sinama = CodeChallenge.compute(CodeChallengeMethod.S256, dogrulayiciKod)
        val adres = AuthenticationRequest.Builder(
            ResponseType(ResponseType.Value.CODE),
            Scope("openid"),
            ClientID(ayar.istemciKimligi),
            ayar.donusAdresi,
        )
            .endpointURI(ayar.girisAdresi)
            .state(state)
            .nonce(nonce)
            .codeChallenge(dogrulayiciKod, CodeChallengeMethod.S256)
            .build()
            .toURI()
        return GirisIstegi(ayar, state.value, nonce.value, dogrulayiciKod.value, sinama.value, adres)
    }

    /** Dönüş adresini okur. Adres kayıtlı dönüş adresi değilse reddeder. */
    fun donusuOku(adres: URI): Donus {
        val kayitli = ayar.donusAdresi
        if (adres.scheme != kayitli.scheme || adres.rawAuthority != kayitli.rawAuthority ||
            adres.rawPath != kayitli.rawPath || adres.rawFragment != null || adres.rawQuery.isNullOrEmpty()
        ) {
            throw GirisHatasi("Dönüş adresi kayıtlı değil.")
        }
        val alanlar = URLUtils.parseParameters(adres.rawQuery)
        if (alanlar.values.any { it.size != 1 }) throw GirisHatasi("Dönüşte yinelenen alan var.")
        fun tek(ad: String): String? = alanlar[ad]?.single()
        return Donus(tek("state"), tek("code"), tek("error"), tek("iss"))
    }

    /**
     * Girişi tamamlar ve yerel oturumu oluşturur.
     * Bekleyen istek her durumda silinir. Aynı yanıt ikinci kez kullanılamaz.
     */
    fun tamamla(donus: Donus): Oturum {
        val istek = synchronized(this) {
            val mevcut = bekleyen ?: throw GirisHatasi("Bekleyen giriş isteği yok.")
            bekleyen = null
            takasSuruyor = true
            mevcut
        }
        try {
            return dogrula(istek, donus).also { oturum = it }
        } finally {
            synchronized(this) { takasSuruyor = false }
        }
    }

    private fun dogrula(istek: GirisIstegi, donus: Donus): Oturum {
        if (donus.hata != null) throw GirisHatasi("Giriş tamamlanmadı.")
        if (donus.saglayici != null && donus.saglayici != ayar.saglayici.toString()) {
            throw GirisHatasi("Sağlayıcı adresi eşleşmedi.")
        }
        val gelenState = donus.state ?: throw GirisHatasi("Giriş isteği eşleşmedi.")
        if (!MessageDigest.isEqual(gelenState.toByteArray(UTF_8), istek.state.toByteArray(UTF_8))) {
            throw GirisHatasi("Giriş isteği eşleşmedi.")
        }
        val kod = donus.kod?.takeIf { it.isNotBlank() } ?: throw GirisHatasi("Giriş kodu gelmedi.")

        val belirtec = kodDegistir(istek, kod)
        val bilgiler = try {
            dogrulayici.validate(belirtec, Nonce(istek.nonce))
        } catch (e: BadJOSEException) {
            throw GirisHatasi("Kimlik yanıtı doğrulanamadı.")
        } catch (e: JOSEException) {
            throw GirisHatasi("Kimlik yanıtı doğrulanamadı.")
        }
        // Keycloak kimlik belirteci türünü "ID" olarak yazar.
        if (bilgiler.getStringClaim("typ") != "ID") throw GirisHatasi("Kimlik yanıtı doğrulanamadı.")
        val azp = bilgiler.getStringClaim("azp")
        if (azp != null && azp != ayar.istemciKimligi) throw GirisHatasi("Kimlik yanıtı doğrulanamadı.")
        val kullanici = bilgiler.subject?.value?.takeIf { it.isNotEmpty() }
            ?: throw GirisHatasi("Kimlik yanıtı doğrulanamadı.")

        return Oturum(kullanici, bilgiler.getStringClaim("preferred_username"))
    }

    // Kodu PKCE doğrulayıcısıyla kimlik belirtecine çevirir.
    private fun kodDegistir(istek: GirisIstegi, kod: String): JWT {
        val yanit = try {
            val http = TokenRequest(
                ayar.belirtecAdresi,
                ClientID(ayar.istemciKimligi),
                AuthorizationCodeGrant(AuthorizationCode(kod), ayar.donusAdresi, CodeVerifier(istek.kodDogrulayici)),
            ).toHTTPRequest()
            http.connectTimeout = zamanAsimiMs
            http.readTimeout = zamanAsimiMs
            OIDCTokenResponseParser.parse(http.send())
        } catch (e: IOException) {
            throw GirisHatasi("Giriş tamamlanamadı.")
        } catch (e: ParseException) {
            throw GirisHatasi("Giriş tamamlanamadı.")
        }
        if (!yanit.indicatesSuccess()) throw GirisHatasi("Giriş tamamlanamadı.")
        val basarili = yanit.toSuccessResponse() as? OIDCTokenResponse
            ?: throw GirisHatasi("Kimlik yanıtı gelmedi.")
        return basarili.getOIDCTokens()?.getIDToken() ?: throw GirisHatasi("Kimlik yanıtı gelmedi.")
    }
}
