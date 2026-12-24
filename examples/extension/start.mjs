import {mkdtempSync, rmSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {createTrial} from './trial.mjs'

const binary = process.env.IDPASS_CHROME
if (!binary) throw new Error('IDPASS_CHROME ile deneme tarayıcısının yolunu belirtin.')

const work = mkdtempSync(join(tmpdir(), 'idpass-p303-'))
process.on('exit', () => rmSync(work, {recursive: true, force: true}))
const {a, b, provider} = await createTrial(work, binary)
function stop() {
  provider.server.close()
  provider.server.closeAllConnections()
}
process.once('SIGINT', stop)
process.once('SIGTERM', stop)
console.log(`Kayıtlı eklentinin paketi: ${a.dir}.crx
Kayıtlı eklenti: ${a.dir}
Kayıtsız eklenti: ${b.dir}
Deneme sayfası: chrome-extension://${a.id}/page.html
Denemeyi Ctrl+C ile bitirin.`)
