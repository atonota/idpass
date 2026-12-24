import assert from 'node:assert/strict'
import test from 'node:test'
import {PublicConfig} from '../oidc/public-config.mjs'

const origin = 'https://portal.example'
const config = {clientId: 'portal', issuer: 'https://pass.idpass.dev/realms/ada', redirectUri: origin + '/callback'}
const lookup = new PublicConfig([{...config, origin, secret: 'not-public', members: ['example']}])
test('ID-210 A: kayıtlı köken yalnız genel ayarları alır', () => {
  assert.deepEqual(lookup.resolve('portal', origin), config)
  const response = lookup.respond(new Request('https://api.idpass.dev/v1/apps/portal', {headers:{Origin:origin}}), 'portal')
  assert.equal(response.headers.get('access-control-allow-origin'),origin)
  assert.equal(response.headers.get('vary'),'Origin')
  return response.json().then(body => assert.deepEqual(body, config))
})
test('ID-210 B: kayıt dışı köken ve bilinmeyen uygulama aynı biçimde reddedilir', async () => {
  for (const bad of ['null', '', origin + '.other.test', origin + '/cb', 'https://portal.example@bad.example']) {
    assert.throws(() => lookup.resolve('portal', bad))
  }
  for(const id of ['portal', 'unknown']) {
    const response=lookup.respond(new Request('https://api.idpass.dev/'),id)
    assert.equal(response.status,403)
    assert.equal(response.headers.has('access-control-allow-origin'),false)
    assert.equal(await response.text(),'')
  }
  assert.throws(()=>new PublicConfig([{...config,origin:'https://other.example'}]))
  assert.throws(()=>new PublicConfig([{...config,origin},{...config,origin}]))
})
