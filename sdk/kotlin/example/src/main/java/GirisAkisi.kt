package org.example.kotlin

// Yalnız ana iş parçacığı durumu değiştirir. Ekran değişince işlem devam eder.
class GirisAkisi {
    enum class Durum { HAZIR, BEKLIYOR, ISLENIYOR, BASARILI, HATA }

    private var goster: ((Durum) -> Unit)? = null
    private var durum = Durum.HAZIR
        set(value) {
            field = value
            goster?.invoke(value)
        }

    fun bagla(ekran: (Durum) -> Unit) {
        goster = ekran
        ekran(durum)
    }

    fun ayir() {
        goster = null
    }

    fun baslat(ac: () -> Unit) {
        if (durum != Durum.HAZIR && durum != Durum.HATA) return
        durum = Durum.BEKLIYOR
        try {
            ac()
        } catch (hata: Exception) {
            durum = Durum.HATA
        }
    }

    fun donus(isle: () -> Unit) {
        if (durum != Durum.BEKLIYOR) return
        durum = Durum.ISLENIYOR
        isle()
    }

    // Bozuk yanıt da iptal gibi SDK'ya iletilir. Bekleyen istek açık kalmaz.
    fun <T> yanitOku(oku: () -> T): T? = try {
        oku()
    } catch (hata: Exception) {
        null
    }

    fun bitir(basarili: Boolean) {
        if (durum != Durum.ISLENIYOR) return
        durum = if (basarili) Durum.BASARILI else Durum.HATA
    }
}
