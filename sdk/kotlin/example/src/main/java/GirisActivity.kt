package org.example.kotlin

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.Gravity
import android.widget.Button
import android.widget.FrameLayout
import id.idpass.sdk.kotlin.AppAuthTarayici
import id.idpass.sdk.kotlin.Donus
import id.idpass.sdk.kotlin.IdpassAyar
import id.idpass.sdk.kotlin.IdpassGiris
import kotlin.concurrent.thread
import org.example.kotlin.GirisAkisi.Durum

private const val GIRIS = 313

private class Islem(ayar: IdpassAyar) {
    val akis = GirisAkisi()
    var tarayici: AppAuthTarayici? = null
    val giris = IdpassGiris(ayar, { checkNotNull(tarayici).ac(it) })

    fun tamamla(veri: Intent?) = akis.donus {
        thread {
            val basarili = try {
                val donus = akis.yanitOku { veri?.let { AppAuthTarayici.donusuOku(it) } }
                    ?: Donus(null, null, "giris_iptal")
                giris.tamamla(donus)
                true
            } catch (hata: Exception) {
                false
            }
            Handler(Looper.getMainLooper()).post { akis.bitir(basarili) }
        }
    }
}

class GirisActivity : Activity() {
    private lateinit var islem: Islem

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        islem = lastNonConfigurationInstance as? Islem ?: Islem(
            IdpassAyar(getString(R.string.issuer), getString(R.string.client), getString(R.string.callback)),
        )
        islem.tarayici = AppAuthTarayici(this) { startActivityForResult(it, GIRIS) }
        val dugme = Button(this)
        val sar = FrameLayout.LayoutParams.WRAP_CONTENT
        setContentView(FrameLayout(this).apply {
            addView(dugme, FrameLayout.LayoutParams(sar, sar, Gravity.CENTER))
        })
        dugme.setOnClickListener { islem.akis.baslat { islem.giris.baslat() } }
        islem.akis.bagla { durum ->
            dugme.isEnabled = durum == Durum.HAZIR || durum == Durum.HATA
            dugme.text = when (durum) {
                Durum.HAZIR -> "Giriş yapın"
                Durum.BEKLIYOR -> "Tarayıcıdan yanıt bekleniyor."
                Durum.ISLENIYOR -> "Giriş doğrulanıyor."
                Durum.BASARILI -> "Oturum açıldı."
                Durum.HATA -> "Giriş tamamlanamadı. Yeniden deneyin."
            }
        }
    }

    override fun onRetainNonConfigurationInstance(): Any = islem

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == GIRIS) islem.tamamla(data.takeIf { resultCode == RESULT_OK })
    }

    override fun onDestroy() {
        islem.akis.ayir()
        islem.tarayici?.kapat()
        islem.tarayici = null
        super.onDestroy()
    }
}
