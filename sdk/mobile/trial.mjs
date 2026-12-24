// Read device metadata only. No installation, launch, password entry, browser data or network service.
import {execFileSync} from 'node:child_process'
import {createInterface} from 'node:readline/promises'
import {pathToFileURL} from 'node:url'

const checks = {
  'IP-P17': [
    'Flutter uygulamasında deneme hesabıyla giriş başarılı mı?',
    'Test düzeninde başka girişe ait yanıt oturum açmadan reddedildi mi?',
  ],
  'IP-P18': [
    'Kotlin uygulamasında giriş sırasında ekranı döndürdünüz mü?',
    'Dönüş yalnız bir kez işlendi mi?',
    'Tekrar döndürünce ilk oturum korundu mu?',
  ],
  'IP-P19': [
    'Swift uygulamasına kayıtlı HTTPS adresi üzerinden döndünüz mü?',
    'Çıkıştan sonra yeni girişi iptal edince bekleyen istek temizlendi mi?',
    'Tekrar denediğinizde yalnız yeni giriş başarılı oldu mu?',
  ],
  'IP-B44': [
    'Eski telefona doğrulama uygulamasını bağladınız mı?',
    'Deneme hesabını kurtarma koduyla yeni telefona taşıdınız mı?',
    'Yeni cihazla temiz bir tarayıcıda giriş başarılı mı?',
    'Eski cihazın güncel doğrulama kodu reddedildi mi?',
    'Kullanılan kurtarma kodu ikinci denemede reddedildi mi?',
  ],
  'IP-P03': [
    'Fiziksel telefona ikinci geçiş anahtarını kaydettiniz mi?',
    'Yeni anahtarla temiz bir tarayıcıda giriş başarılı mı?',
    'İlk anahtarı kaldırdıktan sonra eski anahtarla giriş reddedildi mi?',
    'Yeni anahtarla tekrar giriş başarılı mı?',
  ],
}

function read(command, args) {
  return execFileSync(command, args, {encoding: 'utf8', timeout: 15000, stdio: ['ignore', 'pipe', 'pipe']}).trim()
}

function iphone(run, app) {
  function query(...args) {
    const data = JSON.parse(run('xcrun', ['devicectl', ...args, '--timeout', '10', '-q', '-j', '-']))
    if (data.info.outcome !== 'success') throw new Error()
    return data.result
  }
  const phones = query('list', 'devices').devices.filter(item =>
    item.hardwareProperties?.platform === 'iOS' && item.hardwareProperties.reality === 'physical' &&
    item.connectionProperties?.tunnelState === 'connected')
  if (phones.length !== 1) throw new Error()
  const phone = phones[0]
  const info = {model: phone.hardwareProperties.marketingName, os: phone.deviceProperties.osVersionNumber}
  if (app) {
    const result = query('device', 'info', 'apps', '--device', phone.identifier, '--bundle-id', app)
    const installed = result.apps.find(item => item.bundleIdentifier === app)
    if (!installed) throw new Error()
    info.version = installed.version
  }
  return info
}

function android(run, app) {
  const shell = (...args) => run('adb', ['-d', 'shell', ...args])
  const prop = key => shell('getprop', key)
  if (prop('ro.kernel.qemu') === '1' || prop('ro.boot.qemu') === '1') throw new Error()
  const info = {model: prop('ro.product.model'), os: prop('ro.build.version.release')}
  if (app) {
    if (!shell('pm', 'path', app).startsWith('package:')) throw new Error()
    info.version = shell('dumpsys', 'package', app).match(/\bversionName=([\w.+-]+)/)?.[1]
  }
  return info
}

export function probe(task, platform, app, run = read) {
  if (!Object.hasOwn(checks, task) || !['ios', 'android'].includes(platform)) throw new Error()
  if ((task === 'IP-P18' && platform !== 'android') || (task === 'IP-P19' && platform !== 'ios')) throw new Error()
  const needsApp = ['IP-P17', 'IP-P18', 'IP-P19'].includes(task)
  if (needsApp ? !/^[A-Za-z][\w-]*(?:\.[A-Za-z][\w-]*)+$/.test(app) : app !== undefined) throw new Error()
  const {model, os, version} = platform === 'ios' ? iphone(run, app) : android(run, app)
  if (!model || !os) throw new Error()
  return {task, platform, model, os, app, version, status: 'not_run'}
}

export async function guide(proof, ask) {
  const observations = []
  for (const question of checks[proof.task]) {
    const answer = (await ask(question)).trim().toLowerCase()
    const outcome = answer === 'e' ? 'observed' : answer === 'h' ? 'failed' : 'not_run'
    observations.push({question, outcome})
    if (outcome !== 'observed') return {...proof, observations, status: outcome}
  }
  return {...proof, observations, status: 'review_required'}
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const [, , task, platform, app, mode] = process.argv
    const interactive = mode === '--guide' || app === '--guide'
    const proof = probe(task, platform, app === '--guide' ? undefined : app)
    let result = proof
    if (interactive) {
      if (!process.stdin.isTTY) throw new Error()
      console.error('Yalnız deneme hesabı kullanın. Kod veya parola girmeyin. Evet için e, hayır için h yazın.')
      const input = createInterface({input: process.stdin, output: process.stderr})
      try {
        result = await guide(proof, question => input.question(question + ' '))
      } finally {
        input.close()
      }
    }
    console.log(JSON.stringify({...result, recordedAt: new Date().toISOString()}, null, 2))
    if (interactive && result.status !== 'review_required') process.exitCode = 1
  } catch {
    console.error('Deneme başlamadı. Tek bir yetkili telefon bağlayın. Araçları ve uygulama kimliğini denetleyin.')
    process.exitCode = 1
  }
}
