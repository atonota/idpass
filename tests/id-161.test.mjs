import {test} from 'node:test'
import assert from 'node:assert/strict'
import {randomBytes} from 'node:crypto'
import {withPairwiseSubject} from '../oidc/subjects.mjs'

const client = {clientId:'portal', protocol:'openid-connect', redirectUris:['https://ada.example/cb']}
const salt = randomBytes(32).toString('base64url')
test('ID-161 A: aynı şirketin Keycloak eşlemesi ikinci işlemde değişmez', () => {
  const registered = withPairwiseSubject(client, 'ada.example', salt)
  assert.deepEqual(withPairwiseSubject(registered, 'ada.example', salt), registered)
  assert.equal(registered.protocolMappers.length, 1)
  assert.equal(registered.protocolMappers[0].protocolMapper,'oidc-sha256-pairwise-sub-mapper')
  assert.equal(registered.protocolMappers[0].config.pairwiseSubAlgorithmSalt, salt)
  assert.equal(client.protocolMappers, undefined)
})
test('ID-161 B: şirketler farklı alan kullanır, karışık alanlar reddedilir', () => {
  const other = {...client,redirectUris:['https://bora.example/cb']}
  assert.throws(()=>withPairwiseSubject(other,'ada.example',salt))
  assert.throws(()=>withPairwiseSubject({...client,redirectUris:[...client.redirectUris,...other.redirectUris]},'ada.example',salt))
  assert.throws(()=>withPairwiseSubject(client,'ada.example',''))
  assert.throws(()=>withPairwiseSubject(withPairwiseSubject(client,'ada.example',salt),'ada.example',randomBytes(32).toString('hex')))
  assert.equal(withPairwiseSubject(other,'bora.example',salt).protocolMappers.length,1)
})
