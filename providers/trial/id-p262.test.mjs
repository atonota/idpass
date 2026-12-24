import test from 'node:test'
import assert from 'node:assert/strict'
import {SignJWT, exportJWK, generateKeyPair} from 'jose'
import {createTrial, callback} from './trial.mjs'

// IP-B50: each device runs its own local trial. The first run prints a one-time pairing code.
// The code never contains the subject. Only a signed second login with the same subject matches.
const issuer = 'https://login.example.invalid/realms/trial'
const clientId = 'public-trial'
const person = {identity_provider: 'google', email_verified: true}

async function signedIdp(t) {
  const {privateKey, publicKey} = await generateKeyPair('RS256')
  const keys = [await exportJWK(publicKey)]
  const state = {nonce: undefined, sub: undefined, exchanges: 0}
  t.mock.method(globalThis, 'fetch', async url => {
    if (String(url).endsWith('/certs')) return Response.json({keys})
    state.exchanges++
    const id_token = await new SignJWT({...person, sub: state.sub, nonce: state.nonce})
      .setProtectedHeader({alg: 'RS256'}).setIssuer(issuer).setAudience(clientId)
      .setIssuedAt().setExpirationTime('2m').sign(privateKey)
    return Response.json({access_token: 'unused', token_type: 'Bearer', id_token})
  })
  return state
}

async function login(run, idp, sub, error) {
  const {searchParams} = await run.start()
  idp.nonce = searchParams.get('nonce')
  idp.sub = sub
  const params = new URLSearchParams({iss: issuer, state: searchParams.get('state')})
  if (error) params.set('error', error)
  else params.set('code', 'fixture')
  return run.finish(callback + '?' + params)
}

test('ID-P262-A ikinci cihazdaki imzalı Google girişi ilk cihazdaki kişiyle eşleşir', async t => {
  const idp = await signedIdp(t)
  const first = createTrial({issuer, clientId, provider: 'google', mode: 'ilk'})
  assert.equal(first.instruction, 'Google ile girin.')
  const shown = await login(first, idp, 'kc-user-1')
  const pairing = first.pairing
  assert.match(shown, /Eşleşme kodu/)
  assert.ok(shown.includes(pairing))
  assert.ok(!pairing.includes('kc-user-1'))
  assert.equal(first.instruction, undefined)

  const second = createTrial({issuer, clientId, provider: 'google', mode: 'ikinci', pairing})
  assert.equal(second.instruction, 'İkinci cihazdan aynı hesapla girin.')
  assert.equal(await login(second, idp, 'kc-user-1'), 'Aynı kullanıcı doğrulandı.')
  assert.equal(second.instruction, 'Google ekranından iptal edin.')
  assert.match(await login(second, idp, undefined, 'access_denied'), /erişim reddi/)
  assert.equal(second.instruction, undefined)
  assert.equal(idp.exchanges, 2)
})

test('ID-P262-B başka kişi, iptal, eski veya bozuk kod eşleşmez', async t => {
  const idp = await signedIdp(t)
  const first = createTrial({issuer, clientId, provider: 'google', mode: 'ilk'})
  await login(first, idp, 'kc-user-1')
  const {pairing} = first

  const other = createTrial({issuer, clientId, provider: 'google', mode: 'ikinci', pairing})
  await assert.rejects(login(other, idp, 'kc-user-2'), /koşulu/)
  await assert.rejects(other.start(), 'a failed comparison ends the run')

  // Cancelling on the second device first does not count as a match.
  const cancelled = createTrial({issuer, clientId, provider: 'google', mode: 'ikinci', pairing})
  await assert.rejects(login(cancelled, idp, undefined, 'access_denied'), /koşulu/)

  const later = Date.now() + 11 * 60_000
  for (const options of [{pairing: pairing.slice(0, -2)},
    {pairing: undefined}, {pairing: 'x'}, {now: () => later}, {mode: 'ucuncu'}, {provider: 'apple'}]) {
    assert.throws(() => createTrial({issuer, clientId, provider: 'google', mode: 'ikinci', pairing, ...options}))
  }
  assert.throws(() => createTrial({issuer, clientId, provider: 'google', mode: 'ilk', pairing}))
  assert.equal(idp.exchanges, 2)
})

test('ID-P262 imzalı yanıt geldiğinde süresi dolan eşleşme reddedilir', async t => {
  const idp = await signedIdp(t)
  let clock = Date.now()
  const options = {issuer, clientId, provider: 'google', now: () => clock}
  const first = createTrial({...options, mode: 'ilk'})
  await login(first, idp, 'kc-user-1')
  clock += 9 * 60_000
  const second = createTrial({...options, mode: 'ikinci', pairing: first.pairing})
  clock += 2 * 60_000
  await assert.rejects(login(second, idp, 'kc-user-1'), /koşulu/)
  await assert.rejects(second.start(), /koşulu/)
})
