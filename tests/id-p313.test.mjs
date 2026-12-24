import {after, before, test} from 'node:test'
import assert from 'node:assert/strict'
import {execFileSync} from 'node:child_process'
import {mkdtempSync, rmSync, writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {fileURLToPath} from 'node:url'

const source = fileURLToPath(new URL('../sdk/kotlin/example/src/main/java/GirisAkisi.kt', import.meta.url))
const dir = mkdtempSync(join(tmpdir(), 'id-p313-'))
const jar = join(dir, 'trial.jar')
after(() => rmSync(dir, {recursive: true, force: true}))

before(() => {
  const trial = join(dir, 'Trial.kt')
  writeFileSync(trial, `
import org.example.kotlin.GirisAkisi

fun main(args: Array<String>) {
    val akis = GirisAkisi()
    var baslatma = 0
    var tamamlama = 0
    val ilkEkran = mutableListOf<String>()
    akis.bagla { ilkEkran.add(it.name) }
    akis.baslat { baslatma++ }
    if (args.single() == "invalid") {
        akis.donus {
            val yanit = akis.yanitOku<String> { throw IllegalArgumentException() }
            check(yanit == null)
            tamamlama++
            akis.bitir(false)
        }
        akis.baslat { baslatma++ }
    }
    if (args.single() == "rotate") {
        akis.ayir()
        akis.bagla { }
        akis.baslat { baslatma++ }
    }
    akis.donus { tamamlama++ }
    val yeniEkran = mutableListOf<String>()
    if (args.single() == "rotate") {
        akis.ayir()
        akis.bagla { yeniEkran.add(it.name) }
        akis.donus { tamamlama++ }
    }
    akis.bitir(true)
    akis.donus { tamamlama++ }
    println(listOf(baslatma, tamamlama, ilkEkran.last(), yeniEkran.lastOrNull()).joinToString(" "))
}
`)
  execFileSync('kotlinc', [source, trial, '-include-runtime', '-d', jar])
})

test('ID-P313-A giriş dönüşünü bir kez işler', () => {
  assert.equal(execFileSync('java', ['-jar', jar, 'normal'], {encoding: 'utf8'}).trim(),
    '1 1 BASARILI null')
})

test('ID-P313-B ekran değişince ikinci giriş veya ikinci kod takası başlatmaz', () => {
  assert.equal(execFileSync('java', ['-jar', jar, 'rotate'], {encoding: 'utf8'}).trim(),
    '1 1 BEKLIYOR BASARILI')
})

test('ID-P313-C okunamayan dönüşten sonra yeniden giriş yapılabilir', () => {
  assert.equal(execFileSync('java', ['-jar', jar, 'invalid'], {encoding: 'utf8'}).trim(),
    '2 2 BASARILI null')
})
