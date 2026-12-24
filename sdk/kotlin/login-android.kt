// idpass Android bağdaştırıcısı (ID-193).
//
// Gereken kütüphane: net.openid:appauth:0.11.1
// AppAuth giriş sayfasını sistem tarayıcısında açar. WebView kullanmaz.
// State, nonce ve S256 PKCE değerlerini ortak çekirdek üretir.
// AppAuth dönüşte state değerini kendisi de denetler.
//
// Dönüş adresi doğrulanmış https App Link olmalı.
// Uygulama bildiriminde net.openid.appauth.RedirectUriReceiverActivity için
// android:autoVerify="true" olan https intent-filter tanımlayın.
// Alan adında assetlinks.json dosyası bulunmalı.

package id.idpass.sdk.kotlin

import android.content.Context
import android.content.Intent
import android.net.Uri
import net.openid.appauth.AuthorizationException
import net.openid.appauth.AuthorizationRequest
import net.openid.appauth.AuthorizationResponse
import net.openid.appauth.AuthorizationService
import net.openid.appauth.AuthorizationServiceConfiguration
import net.openid.appauth.ResponseTypeValues

/**
 * Çekirdeğin istediği tarayıcıyı AppAuth ile açar.
 * baslat, AppAuth niyetini başlatır. Örneğin ActivityResultLauncher.launch verilebilir.
 */
class AppAuthTarayici(
    context: Context,
    private val baslat: (Intent) -> Unit,
) : YetkiTarayicisi {
    private val servis = AuthorizationService(context)

    override fun ac(istek: GirisIstegi) {
        val ayar = istek.ayar
        val yapilandirma = AuthorizationServiceConfiguration(
            Uri.parse(ayar.girisAdresi.toString()),
            Uri.parse(ayar.belirtecAdresi.toString()),
        )
        val yetkiIstegi = AuthorizationRequest.Builder(
            yapilandirma,
            ayar.istemciKimligi,
            ResponseTypeValues.CODE,
            Uri.parse(ayar.donusAdresi.toString()),
        )
            .setScope("openid")
            .setState(istek.state)
            .setNonce(istek.nonce)
            .setCodeVerifier(istek.kodDogrulayici, istek.kodSinamasi, istek.sinamaYontemi)
            .build()
        baslat(servis.getAuthorizationRequestIntent(yetkiIstegi))
    }

    /** Etkinlik kapanınca çağırın. */
    fun kapat() {
        servis.dispose()
    }

    companion object {
        /** AppAuth sonucunu çekirdeğin anladığı yanıta çevirir. Sonucu IdpassGiris.tamamla alır. */
        fun donusuOku(veri: Intent): Donus {
            val hata = AuthorizationException.fromIntent(veri)
            if (hata != null) return Donus(null, null, hata.error ?: "giris_iptal")
            val yanit = AuthorizationResponse.fromIntent(veri)
            if (yanit != null) {
                return Donus(yanit.state, yanit.authorizationCode, saglayici = yanit.additionalParameters["iss"])
            }
            return Donus(null, null, "giris_iptal")
        }
    }
}
