import test from 'node:test'
import assert from 'node:assert/strict'
import {readFile} from 'node:fs/promises'
import {IdentityTokenVerifier} from '../headless.mjs'

const realm = JSON.parse(await readFile(new URL('../keycloak.json', import.meta.url), 'utf8'))
const clientId = realm.clients.find(client => client.publicClient && client.enabled !== false)?.clientId ?? 'idpass-local'
const issuer = `http://localhost:8080/realms/${realm.realm}`

const b64 = bytes => Buffer.from(bytes).toString('base64url')
const json = value => b64(new TextEncoder().encode(JSON.stringify(value)))
const RS256 = {name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256'}

// Stands in for the jose package. Only the calls IdentityTokenVerifier makes are covered.
const jose = {
  createLocalJWKSet(jwks) {
    const keys = jwks.keys.filter(key => key.use === 'sig' && key.kty === 'RSA')
    return async header => {
      const found = keys.filter(key => !header.kid || key.kid === header.kid)
      if (found.length !== 1) {
        throw Object.assign(new Error('no applicable key found'), {code: 'ERR_JWKS_NO_MATCHING_KEY'})
      }
      return crypto.subtle.importKey('jwk', {kty: 'RSA', n: found[0].n, e: found[0].e}, RS256, false, ['verify'])
    }
  },
  async jwtVerify(token, getKey, {issuer: iss, audience, algorithms}) {
    const [h, p, s] = token.split('.')
    const header = JSON.parse(Buffer.from(h, 'base64url'))
    if (!algorithms.includes(header.alg)) throw new Error('alg')
    const key = await getKey(header, {payload: p, signature: s})
    const ok = await crypto.subtle.verify(RS256, key, Buffer.from(s, 'base64url'), new TextEncoder().encode(`${h}.${p}`))
    if (!ok) throw new Error('signature verification failed')
    const payload = JSON.parse(Buffer.from(p, 'base64url'))
    if (payload.iss !== iss) throw new Error('iss')
    if (![payload.aud].flat().includes(audience)) throw new Error('aud')
    return {payload, protectedHeader: header}
  },
}

// One isolated Keycloak certs endpoint per trial.
class TrialProvider {
  published = []
  certsCalls = 0

  async addKey(kid) {
    const pair = await crypto.subtle.generateKey(RS256, true, ['sign', 'verify'])
    const {n, e} = await crypto.subtle.exportKey('jwk', pair.publicKey)
    const key = {kid, pair, jwk: {kid, kty: 'RSA', alg: 'RS256', use: 'sig', n, e}}
    return key
  }

  publish(...keys) { this.published = keys }

  fetch = async url => {
    assert.equal(url, `${issuer}/protocol/openid-connect/certs`)
    this.certsCalls++
    await new Promise(resolve => setTimeout(resolve, 5))
    const keys = this.published.map(key => key.jwk)
    return {ok: true, json: async () => ({keys})}
  }

  async sign(key, claims) {
    const now = Math.floor(Date.now() / 1000)
    const head = json({alg: 'RS256', typ: 'JWT', kid: key.kid})
    const body = json({typ: 'ID', iss: issuer, aud: clientId, azp: clientId, sub: 'user-124', iat: now, exp: now + 300, ...claims})
    const signature = await crypto.subtle.sign(RS256, key.pair.privateKey, new TextEncoder().encode(`${head}.${body}`))
    return `${head}.${body}.${b64(new Uint8Array(signature))}`
  }
}

function trial() {
  const provider = new TrialProvider()
  const verifier = IdentityTokenVerifier.forClient(realm, clientId, {library: jose, fetch: provider.fetch, cooldownMs: 0})
  return {provider, verifier}
}

test('ID-124-A yeni yayınlanmış anahtar: güncel kimlik yanıtı doğrulanır', async () => {
  const {provider, verifier} = trial()
  const oldKey = await provider.addKey('old')
  provider.publish(oldKey)
  assert.deepEqual(await verifier.verify(await provider.sign(oldKey)), {issuer, subject: 'user-124'})
  assert.equal(provider.certsCalls, 1)

  const changes = []
  verifier.subscribe(event => changes.push(event))
  const newKey = await provider.addKey('new')
  provider.publish(oldKey, newKey)
  const fresh = await provider.sign(newKey, {nonce: 'n-124'})

  // Concurrent requests share one refresh of the provider's keys.
  const results = await Promise.all(Array.from({length: 5}, () => verifier.verify(fresh, {nonce: 'n-124'})))
  for (const identity of results) assert.deepEqual(identity, {issuer, subject: 'user-124'})
  assert.equal(provider.certsCalls, 2)
  assert.deepEqual(verifier.keyIds, ['old', 'new'])
  assert.deepEqual(changes, [{type: 'keys-changed', added: ['new'], removed: []}])

  // A known key needs no new request.
  await verifier.verify(fresh)
  assert.equal(provider.certsCalls, 2)
})

test('ID-124-B bilinmeyen anahtar: doğrulama atlanmaz', async () => {
  const {provider, verifier} = trial()
  const known = await provider.addKey('known')
  provider.publish(known)
  await verifier.verify(await provider.sign(known))

  const unknown = await provider.addKey('unknown')
  const forged = await provider.sign(unknown)
  await assert.rejects(verifier.verify(forged), /Geçersiz kimlik yanıtı/)
  assert.equal(provider.certsCalls, 2)

  // A key id the provider lists does not help a token signed by another key.
  const spoofed = await provider.sign({...unknown, kid: 'known'})
  await assert.rejects(verifier.verify(spoofed), /Geçersiz kimlik yanıtı/)

  // A failed refresh keeps rejecting the unknown key and keeps the known one.
  const strict = IdentityTokenVerifier.forClient(realm, clientId, {library: jose, fetch: async url => {
    if (strict.keyIds.length === 0) return {ok: true, json: async () => ({keys: [known.jwk]})}
    return {ok: false}
  }, cooldownMs: 0})
  await strict.verify(await provider.sign(known))
  await assert.rejects(strict.verify(forged), /anahtarları alınamadı/)
  assert.deepEqual(await strict.verify(await provider.sign(known)), {issuer, subject: 'user-124'})
})

test('ID-124 refresh is rate limited and other clients are rejected', async () => {
  let now = 1_000_000
  const provider = new TrialProvider()
  const verifier = IdentityTokenVerifier.forClient(realm, clientId, {library: jose, fetch: provider.fetch, now: () => now})
  const known = await provider.addKey('known')
  provider.publish(known)
  const unknown = await provider.addKey('unknown')
  // exp uses the real clock, so the fake clock only drives the cooldown.
  now = Date.now()
  await verifier.verify(await provider.sign(known))
  await assert.rejects(verifier.verify(await provider.sign(unknown)))
  assert.equal(provider.certsCalls, 1)
  now += 30_000
  await assert.rejects(verifier.verify(await provider.sign(unknown)))
  assert.equal(provider.certsCalls, 2)

  await assert.rejects(verifier.verify(await provider.sign(known, {aud: 'other-client'})), /Geçersiz kimlik yanıtı/)
  await assert.rejects(verifier.verify(await provider.sign(known, {nonce: 'a'}), {nonce: 'b'}), /Geçersiz kimlik yanıtı/)
  for (const claims of [{azp: 'other'}, {typ: 'Bearer'}, {iat: null}]) {
    await assert.rejects(verifier.verify(await provider.sign(known, claims)))
  }
  const valid = await provider.sign(known)
  now += 61_000
  provider.publish(unknown)
  await assert.rejects(verifier.verify(valid))
  assert.deepEqual(verifier.keyIds, ['unknown'])
  assert.throws(() => new IdentityTokenVerifier({issuer: 'http://id.example.test/realms/r', clientId, library: jose}))
})
