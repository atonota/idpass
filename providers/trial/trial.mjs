// Operator-run test only. Never persist the browser response, tokens or identifiers.
import * as oidc from 'openid-client'
import {createHmac, randomBytes, timingSafeEqual} from 'node:crypto'
import {createServer} from 'node:http'
import {createInterface} from 'node:readline/promises'
import {pathToFileURL} from 'node:url'

const origin = 'http://127.0.0.1:49360'
export const callback = origin + '/callback'
const steps = new Map([
  ['google', ['Google ile girin.', 'İkinci cihazdan aynı hesapla girin.', 'Google ekranından iptal edin.']],
  ['apple', ['Apple girişinde adresi gizleyin.', 'Aynı Apple hesabıyla tekrar girin.']],
  ['facebook', ['Onaylı Facebook hesabıyla girin.', 'Aynı adresi sunan ayrı ve doğrulanmamış deneme kimliğiyle girin.']],
  ['microsoft', ['İzinli kuruluştan girin.', 'Diğer deneme kuruluşundan giriş deneyin.']],
])

// IP-B50 on two devices: each device runs its own local trial on its own 127.0.0.1.
// The first run shows a short-lived pairing code. The code holds a keyed hash, never the subject.
const googleSteps = {ilk: ['Google ile girin.'], ikinci: ['İkinci cihazdan aynı hesapla girin.', 'Google ekranından iptal edin.']}
const pairingLife = 10 * 60_000

function ensure(condition) {
  if (!condition) throw new Error('Deneme koşulu karşılanmadı.')
}

function pairingMac(salt, issuer, clientId, sub, time) {
  return createHmac('sha256', salt).update(JSON.stringify([issuer, clientId, sub, time])).digest().subarray(0, 16)
}

function createPairing(issuer, clientId, sub, time) {
  const salt = randomBytes(16)
  const mac = pairingMac(salt, issuer, clientId, sub, time)
  return ['p1', time.toString(36), salt.toString('base64url'), mac.toString('base64url')].join('.')
}

function validTime(time, now) {
  return now - time < pairingLife && time - now <= 60_000
}

function readPairing(code, now) {
  const parts = typeof code === 'string' ? code.trim().split('.') : []
  ensure(parts.length === 4 && parts[0] === 'p1' && /^[a-z0-9]{1,12}$/.test(parts[1]))
  const time = parseInt(parts[1], 36)
  ensure(validTime(time, now))
  const [salt, mac] = [parts[2], parts[3]].map(part => Buffer.from(part, 'base64url'))
  ensure(salt.length === 16 && mac.length === 16)
  ensure(salt.toString('base64url') === parts[2] && mac.toString('base64url') === parts[3])
  return {time, salt, mac}
}

export function checkIdentity(provider, claims, previous, tenant) {
  ensure(steps.has(provider) && claims?.identity_provider === provider)
  ensure(typeof claims.sub === 'string' && claims.sub.trim())
  if (previous !== undefined) ensure(claims.sub === previous)
  if (provider === 'microsoft') {
    ensure(tenant && claims.idp_tenant === tenant)
  } else if (provider !== 'apple' || previous === undefined) {
    ensure(claims.email_verified === true)
    if (provider === 'facebook') ensure(typeof claims.email === 'string' && claims.email.trim())
    if (provider === 'apple') ensure(/^[^@\s]+@privaterelay\.appleid\.com$/i.test(claims.email))
  }
}

export function createTrial({issuer, clientId, provider, tenant, mode, pairing, now = Date.now}) {
  ensure(steps.has(provider) && typeof clientId === 'string' && clientId.trim())
  ensure(mode === undefined || (provider === 'google' && Object.hasOwn(googleSteps, mode)))
  ensure((mode === 'ikinci') === (pairing !== undefined))
  const paired = mode === 'ikinci' ? readPairing(pairing, now()) : undefined
  const address = new URL(issuer)
  ensure(address.protocol === 'https:' && address.origin + address.pathname === issuer)
  ensure(/^\/realms\/[A-Za-z0-9_-][A-Za-z0-9._-]*$/.test(address.pathname))
  if (provider === 'microsoft') ensure(/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/i.test(tenant))
  const base = issuer + '/protocol/openid-connect'
  const config = new oidc.Configuration({
    issuer, authorization_endpoint: base + '/auth', token_endpoint: base + '/token',
    jwks_uri: base + '/certs', authorization_response_iss_parameter_supported: true,
  }, clientId, {id_token_signed_response_alg:'RS256'}, oidc.None())
  oidc.enableNonRepudiationChecks(config)
  let step = 0, pending, previous, shown, closed = false
  const plan = mode ? googleSteps[mode] : steps.get(provider)
  return {
    get instruction() { return plan[step] },
    get pairing() { return shown },
    async start() {
      ensure(!closed && !pending && step < plan.length)
      const challenge = {
        pkceCodeVerifier: oidc.randomPKCECodeVerifier(),
        expectedNonce: oidc.randomNonce(), expectedState: oidc.randomState(),
      }
      pending = challenge
      return oidc.buildAuthorizationUrl(config, {
        response_type:'code', redirect_uri:callback, scope:'openid email',
        prompt:'login', kc_idp_hint:provider,
        state:challenge.expectedState, nonce:challenge.expectedNonce,
        code_challenge_method:'S256', code_challenge:await oidc.calculatePKCECodeChallenge(challenge.pkceCodeVerifier),
      })
    },
    async finish(url) {
      const target = new URL(url)
      const p = target.searchParams
      ensure(pending && target.origin + target.pathname === callback && !target.hash && !target.username && !target.password)
      ensure(p.get('state') === pending.expectedState && [...p.keys()].length === new Set(p.keys()).size)
      ensure(p.get('iss') === issuer && p.has('code') !== p.has('error'))
      const checks = pending
      pending = undefined
      const negative = provider !== 'apple' && mode !== 'ilk' && step === plan.length - 1
      if (negative) {
        // No token exchange for a negative case. An error redirect alone cannot prove the reason.
        ensure(p.get('error') === 'access_denied')
        step++
        return 'Dönüşte erişim reddi görüldü. Nedeni ve hesap sayısını panelden doğrulayın.'
      }
      ensure(p.get('code'))
      const result = await oidc.authorizationCodeGrant(config, target, checks)
      const claims = result.claims()
      const compare = paired && step === 0
      checkIdentity(provider, claims, compare ? undefined : previous, tenant)
      if (compare) {
        const same = validTime(paired.time, now()) &&
          timingSafeEqual(pairingMac(paired.salt, issuer, clientId, claims.sub, paired.time), paired.mac)
        closed = !same
        ensure(same)
      }
      previous = claims.sub
      step++
      if (mode === 'ilk') {
        shown = createPairing(issuer, clientId, claims.sub, now())
        return 'İmzalı kimlik yanıtı doğrulandı. Eşleşme kodu: ' + shown +
          '\nKodu ikinci cihazdaki denemeye on dakika içinde elle yazın. Kodu bir yere kaydetmeyin.'
      }
      return step === 1 && !compare ? 'İmzalı kimlik yanıtı doğrulandı.' : 'Aynı kullanıcı doğrulandı.'
    },
  }
}

// A refused redirect has no signed e-mail claim. Only the operator can confirm the collision.
export async function facebookReview(phase, confirm) {
  ensure(phase === 'before' || phase === 'after')
  const prompt = phase === 'before'
    ? 'İlk hesabın bağlı kimlikleri ve oturumları panelde kontrol edildi mi?\n' +
      'İkinci kimlik ayrı ve yetkili mi? İlk hesapla aynı e-posta adresini doğrulanmamış olarak sunuyor mu?'
    : 'İlk hesabın bağlı kimlikleri ve oturumları önceki hâliyle karşılaştırıldı mı?\n' +
      'Aynı adresin sunulduğunu ve ikinci kimliğin erişim alamadığını doğruladınız mı?'
  if (await confirm(prompt) !== true) throw new Error('IP-B51 denenmedi.')
}

// The code is typed in, never passed as an argument, so it stays out of the process list and shell history.
async function askPairing() {
  if (!process.stdin.isTTY) return undefined
  const input = createInterface({input:process.stdin, output:process.stdout})
  try {
    return await input.question('İlk cihazdaki eşleşme kodunu yazın. ', {signal:AbortSignal.timeout(90_000)})
  } catch { return undefined } finally { input.close() }
}

async function confirmPanel(prompt) {
  if (!process.stdin.isTTY) return false
  const input = createInterface({input:process.stdin, output:process.stdout})
  try {
    const answer = await input.question(prompt + '\nTüm koşullar doğrulandıysa “evet” yazın. ', {
      signal:AbortSignal.timeout(90_000),
    })
    return answer.trim() === 'evet'
  } finally { input.close() }
}

function serve(run, provider) {
  let accepting = true, finished = false, reviewing = false
  const server = createServer(async (request, response) => {
    response.setHeader('Cache-Control', 'no-store')
    response.setHeader('Referrer-Policy', 'no-referrer')
    response.setHeader('Content-Type', 'text/plain; charset=utf-8')
    if (request.method !== 'GET' || request.headers.host !== new URL(origin).host) return response.writeHead(400).end()
    if (request.url === '/result') {
      response.end('Bu pencereyi kapatın. Terminalden devam edin.')
      if (finished) stop()
      return
    }
    if (finished || reviewing) return response.writeHead(410).end()
    if (request.url === '/start' && accepting) {
      accepting = false
      try {
        const target = await run.start()
        return response.writeHead(302, {Location:target.href}).end()
      } catch { return fail(response) }
    }
    if (!request.url.startsWith('/callback?') || accepting) return response.writeHead(404).end()
    try {
      reviewing = true
      const outcome = await run.finish(origin + request.url)
      console.log(outcome)
      response.writeHead(303, {Location:'/result'}).end()
      if (provider === 'facebook') {
        await facebookReview(run.instruction ? 'before' : 'after', confirmPanel)
        if (!run.instruction) {
          console.log('IP-B51 için deneme sorumlusu panel kontrollerini doğruladı. Ret yanıtı yalnızca bir gözlemdir.')
          return stop()
        }
      }
      reviewing = false
      if (!run.instruction) { finished = true; return }
      accepting = true
      prompt()
    } catch { fail(response) }
  })
  function prompt() { console.log(run.instruction, origin + '/start') }
  function stop() { clearTimeout(timer); server.close() }
  function fail(response) {
    if (provider === 'facebook') console.error('IP-B51 denenmedi. Panel ve hesap koşullarını doğrulayın.')
    else console.error('Dönüş doğrulanamadı. Kimlik sunucusundaki deneme kaydını kontrol edin.')
    process.exitCode = 1
    if (!response || response.headersSent) return stop()
    accepting = false
    finished = true
    response.writeHead(303, {Location:'/result'}).end()
  }
  const timer = setTimeout(fail, 10 * 60_000)
  server.on('error', () => fail())
  server.listen(49360, '127.0.0.1', prompt)
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const [provider, issuer, clientId, extra] = process.argv.slice(2)
    const tenant = provider === 'microsoft' ? extra : undefined
    const mode = provider === 'google' ? extra : undefined
    const pairing = mode === 'ikinci' ? await askPairing() : undefined
    serve(createTrial({provider, issuer, clientId, tenant, mode, pairing}), provider)
  } catch {
    console.error('Sağlayıcıyı, HTTPS adresini, istemciyi ve gerekiyorsa kuruluşu kontrol edin.')
    process.exitCode = 1
  }
}
