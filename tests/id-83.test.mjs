import test from 'node:test'
import assert from 'node:assert/strict'
import {PhoneVerification, KeycloakPhoneDirectory} from '@atonota/idpass/phone'

const issuer = 'http://localhost:8080/realms/idpass-local'
const ayse = Object.freeze({issuer, subject: 'u-ayse'})
const first = '+90 532 000 00 01'
const second = '+905320000002'

// Each test opens its own sandbox: its own sender, its own directory and its own clock.
function sandbox(options = {}) {
  const outbox = []
  const verified = []
  const sender = {send: async message => { outbox.push(message) }}
  const directory = {setVerifiedPhone: async (identity, phone) => { verified.push({...identity, phone}) }}
  let time = 0
  const service = new PhoneVerification({sender, directory, operations: ['verify-phone', 'change-phone'], now: () => time, ...options})
  return {service, outbox, verified, tick: ms => { time += ms }}
}

test('ID-83-A doğru deneme kodu ilgili numarayı doğrular', async () => {
  const {service, outbox, verified} = sandbox()
  await service.request({identity: ayse, phone: first, operation: 'verify-phone'})
  assert.equal(outbox.length, 1)
  assert.equal(outbox[0].phone, '+905320000001')
  assert.match(outbox[0].code, /^\d{6}$/)

  const result = await service.confirm({identity: ayse, phone: first, operation: 'verify-phone', code: outbox[0].code})
  assert.deepEqual({...result}, {verified: true, phone: '+905320000001', operation: 'verify-phone'})
  assert.deepEqual(verified, [{issuer, subject: 'u-ayse', phone: '+905320000001'}])

  const again = await service.confirm({identity: ayse, phone: first, operation: 'verify-phone', code: outbox[0].code})
  assert.equal(again.verified, false, 'a code works only once')
})

test('ID-83-B başka numaraya ait kod doğrulamayı başarısız bırakır', async () => {
  const {service, outbox, verified} = sandbox()
  await service.request({identity: ayse, phone: first, operation: 'verify-phone'})
  const foreign = outbox[0].code

  const result = await service.confirm({identity: ayse, phone: second, operation: 'verify-phone', code: foreign})
  assert.deepEqual({...result}, {verified: false})
  assert.deepEqual(verified, [])
  assert.equal(JSON.stringify(result).includes(foreign), false)
})

test('Kod yalnız istendiği işlem ve kişi için geçerlidir', async () => {
  const {service, outbox, verified} = sandbox()
  await service.request({identity: ayse, phone: first, operation: 'verify-phone'})
  const {code} = outbox[0]
  const other = {issuer, subject: 'u-mehmet'}
  assert.equal((await service.confirm({identity: ayse, phone: first, operation: 'change-phone', code})).verified, false)
  assert.equal((await service.confirm({identity: other, phone: first, operation: 'verify-phone', code})).verified, false)
  assert.equal((await service.confirm({identity: {issuer: 'https://evil.test/realms/x', subject: 'u-ayse'}, phone: first, operation: 'verify-phone', code})).verified, false)
  assert.equal((await service.confirm({identity: ayse, phone: first, operation: 'verify-phone', code})).verified, true)
  assert.equal(verified.length, 1)
})

test('Süresi dolan kod numarayı doğrulamaz', async () => {
  const {service, outbox, verified, tick} = sandbox({ttlSeconds: 60})
  await service.request({identity: ayse, phone: first, operation: 'verify-phone'})
  tick(60_000)
  assert.equal((await service.confirm({identity: ayse, phone: first, operation: 'verify-phone', code: outbox[0].code})).verified, false)
  assert.deepEqual(verified, [])
})

test('Yanlış denemeler sınırı aşınca kod geçersiz olur', async () => {
  const {service, outbox} = sandbox({maxAttempts: 3})
  await service.request({identity: ayse, phone: first, operation: 'verify-phone'})
  const {code} = outbox[0]
  const wrong = code === '000000' ? '000001' : '000000'
  for (let i = 0; i < 3; i++) {
    assert.equal((await service.confirm({identity: ayse, phone: first, operation: 'verify-phone', code: wrong})).verified, false)
  }
  assert.equal((await service.confirm({identity: ayse, phone: first, operation: 'verify-phone', code})).verified, false)
})

test('Yeni kod eskisini geçersiz kılar', async () => {
  const {service, outbox} = sandbox()
  await service.request({identity: ayse, phone: first, operation: 'verify-phone'})
  await service.request({identity: ayse, phone: first, operation: 'verify-phone'})
  const [old, fresh] = outbox
  if (old.code !== fresh.code) {
    assert.equal((await service.confirm({identity: ayse, phone: first, operation: 'verify-phone', code: old.code})).verified, false)
  }
  assert.equal((await service.confirm({identity: ayse, phone: first, operation: 'verify-phone', code: fresh.code})).verified, true)
})

test('Gönderim hatası kodu ve numarayı hata iletisine koymaz', async () => {
  let sent
  const service = new PhoneVerification({
    sender: {send: async message => { sent = message; throw new Error('gateway ' + message.code + ' ' + message.phone) }},
    directory: {setVerifiedPhone: async () => {}},
  })
  await assert.rejects(service.request({identity: ayse, phone: first, operation: 'verify-phone'}), error => {
    assert.equal(error.message, 'Doğrulama kodu gönderilemedi')
    assert.equal(error.message.includes(sent.code), false)
    return true
  })
  assert.equal((await service.confirm({identity: ayse, phone: first, operation: 'verify-phone', code: sent.code})).verified, false)
})

test('Geçersiz numara ve bilinmeyen işlem reddedilir', async () => {
  const {service, outbox} = sandbox()
  await assert.rejects(service.request({identity: ayse, phone: '0532 000', operation: 'verify-phone'}), TypeError)
  await assert.rejects(service.request({identity: ayse, phone: first, operation: 'delete-account'}), TypeError)
  await assert.rejects(service.request({identity: {issuer}, phone: first, operation: 'verify-phone'}), TypeError)
  assert.equal(outbox.length, 0)
})

// Stands in for the Keycloak 26 Admin REST API. No live server is contacted.
test('Doğrulanan numara Keycloak kullanıcı özelliğine yazılır', async () => {
  const calls = []
  const user = {enabled: true, id: 'u-ayse', email: 'ayse@example.test', attributes: {locale: ['tr']}}
  const fetch = async (url, init = {}) => {
    calls.push({url, method: init.method ?? 'GET', auth: init.headers.authorization, body: init.body && JSON.parse(init.body)})
    return {ok: true, json: async () => structuredClone(user)}
  }
  const directory = new KeycloakPhoneDirectory({url: 'http://localhost:8080', realm: 'idpass-local', accessToken: async () => 'svc', fetch})
  await directory.setVerifiedPhone(ayse, '+905320000001')
  assert.deepEqual(calls.map(call => [call.method, call.url]), [
    ['GET', 'http://localhost:8080/admin/realms/idpass-local/users/u-ayse'],
    ['PUT', 'http://localhost:8080/admin/realms/idpass-local/users/u-ayse'],
  ])
  assert.equal(calls[1].auth, 'Bearer svc')
  assert.deepEqual(calls[1].body.attributes, {locale: ['tr'], phone_number: ['+905320000001'], phone_number_verified: ['true']})
  assert.deepEqual(Object.keys(calls[1].body), ['attributes'])
  assert.equal('credentials' in calls[1].body, false)

  await assert.rejects(directory.setVerifiedPhone({issuer: 'https://other.test/realms/idpass-local', subject: 'u-ayse'}, '+905320000001'))
  assert.equal(calls.length, 2)
})

test('Keycloak telefon alanlarını kullanıcıya salt okunur tutar', async () => {
  const {readFileSync} = await import('node:fs')
  const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url)))
  const [provider] = realm.components['org.keycloak.userprofile.UserProfileProvider']
  const {attributes} = JSON.parse(provider.config['kc.user.profile.config'][0])
  for (const name of ['phone_number', 'phone_number_verified']) {
    const attribute = attributes.find(item => item.name === name)
    assert.ok(attribute, name)
    assert.deepEqual(attribute.permissions.edit, ['admin'])
    assert.equal(attribute.required, undefined)
  }
  const pattern = new RegExp(attributes.find(item => item.name === 'phone_number').validations.pattern.pattern)
  assert.ok(pattern.test('+905320000001'))
  assert.equal(pattern.test('05320000001'), false)
})
