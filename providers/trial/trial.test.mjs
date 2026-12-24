import test from 'node:test'
import assert from 'node:assert/strict'
import {SignJWT, exportJWK, generateKeyPair} from 'jose'
import {createTrial, checkIdentity, callback, facebookReview} from './trial.mjs'

const issuer = 'https://login.example.invalid/realms/trial'
const tenant = 'aaaaaaaa-1111-2222-3333-444444444444'
const claims = {sub: 'same-person', identity_provider: 'google', email_verified: true}
const trial = () => createTrial({issuer, clientId: 'public-trial', provider: 'google'})

test('One challenge per step, PKCE, nonce, provider, fresh login and fixed redirect', async () => {
  const run = trial()
  const url = await run.start()
  const params = Object.fromEntries(url.searchParams)
  assert.equal(url.origin, new URL(issuer).origin)
  assert.equal(params.redirect_uri, callback)
  assert.equal(params.kc_idp_hint, 'google')
  assert.equal(params.prompt, 'login')
  assert.equal(params.code_challenge_method, 'S256')
  assert.ok(params.code_challenge && params.nonce && params.state)
  assert.ok(!params.code_verifier)
  await assert.rejects(run.start())
  const denied = callback + '?error=access_denied&iss=' + issuer + '&state=' + params.state
  await assert.rejects(run.finish(denied + '&code=unused'))
  await assert.rejects(run.finish(denied + '&state=other'))
  await assert.rejects(run.finish(denied.replace(params.state, 'other')))
  await assert.rejects(run.finish(denied.replace('127.0.0.1', 'localhost')))
  await assert.rejects(run.finish(denied)) // refusal without a positive baseline
})

test('Unknown provider, incomplete tenant and untrusted issuer stop before browser login', () => {
  for (const change of [{provider:'other'}, {provider:'microsoft'}, {issuer:'http://example.org/realms/trial'},
    {issuer:issuer + '?other=true'}, {issuer:'https://u:p@example.org/realms/trial'}]) {
    assert.throws(() => createTrial({issuer, clientId:'trial', provider:'apple', ...change}))
  }
})

test('Google checks verified mail and stable subject, not the visible address', () => {
  assert.doesNotThrow(() => checkIdentity('google', claims, claims.sub))
  for (const change of [{sub:'other'}, {identity_provider:'facebook'}, {email_verified:false}, {sub:''}]) {
    assert.throws(() => checkIdentity('google', {...claims, ...change}, claims.sub))
  }
})

test('Apple relay is required once, the second signed response may omit the address', () => {
  const apple = {identity_provider:'apple', sub:'apple-person'}
  assert.throws(() => checkIdentity('apple', apple))
  assert.throws(() => checkIdentity('apple', {...apple, email_verified:true, email:'person@example.invalid'}))
  assert.doesNotThrow(() => checkIdentity('apple', {...apple, email_verified:true, email:'test@privaterelay.appleid.com'}))
  assert.doesNotThrow(() => checkIdentity('apple', apple, apple.sub))
  assert.throws(() => checkIdentity('apple', apple, 'other'))
})

test('Microsoft requires the configured tenant. Facebook requires a verified address', () => {
  const ms = {...claims, identity_provider:'microsoft', idp_tenant:tenant}
  assert.doesNotThrow(() => checkIdentity('microsoft', ms, undefined, tenant))
  assert.throws(() => checkIdentity('microsoft', {...ms, idp_tenant:'other'}, undefined, tenant))
  assert.throws(() => checkIdentity('microsoft', {...ms, idp_tenant:undefined}, undefined, tenant))
  const fb = {...claims, identity_provider:'facebook', email:'trial@example.invalid'}
  assert.doesNotThrow(() => checkIdentity('facebook', fb))
  assert.throws(() => checkIdentity('facebook', {...fb, email:undefined}))
  assert.throws(() => checkIdentity('facebook', {...fb, email_verified:false}))
})

test('Signed fixture returns the same user twice. Refusal never calls the token endpoint', async t => {
  const {privateKey, publicKey} = await generateKeyPair('RS256')
  const expected = await exportJWK(publicKey)
  let nonce
  let exchanges = 0
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    if (String(url) === issuer + '/protocol/openid-connect/certs') {
      return Response.json({keys:[expected]})
    }
    assert.equal(String(url), issuer + '/protocol/openid-connect/token')
    assert.ok(new URLSearchParams(options.body).get('code_verifier'))
    exchanges++
    const id_token = await new SignJWT({...claims, nonce}).setProtectedHeader({alg:'RS256'})
      .setIssuer(issuer).setAudience('public-trial').setIssuedAt().setExpirationTime('2m').sign(privateKey)
    return Response.json({access_token:'unused', token_type:'Bearer', id_token})
  })
  const run = trial()
  for (const i of [1, 2, 3]) {
    const {searchParams} = await run.start()
    nonce = searchParams.get('nonce')
    const params = new URLSearchParams({iss:issuer, state:searchParams.get('state')})
    if (i === 3) params.set('error', 'access_denied')
    else params.set('code', 'fixture-' + i)
    const url = callback + '?' + params
    await run.finish(url)
    await assert.rejects(run.finish(url))
  }
  assert.equal(exchanges, 2)
  assert.equal(run.instruction, undefined)
  await assert.rejects(run.start())
})

test('Facebook requires a separate unverified identity with the same address and panel checks', async () => {
  const prompts = []
  const confirm = async text => { prompts.push(text); return true }
  await facebookReview('before', confirm)
  await facebookReview('after', confirm)
  assert.match(prompts[0], /aynı e-posta adresini/)
  assert.match(prompts[0], /doğrulanmamış/)
  assert.match(prompts[0], /ayrı/)
  for (const prompt of prompts) assert.match(prompt, /bağlı kimlikleri ve oturumları/)
  for (const phase of ['before', 'after']) {
    await assert.rejects(facebookReview(phase, async () => false), /denenmedi/)
    await assert.rejects(facebookReview(phase, async () => undefined), /denenmedi/)
  }
})
