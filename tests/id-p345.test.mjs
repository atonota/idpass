import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {DirectoryAccounts, rehearseDirectoryMove} from '@atonota/idpass/directory'

// ID-P345 (IP-E12): the approved sample directory moves to a separate organization and back.
// Only made-up trial people are used. No real directory, account or customer data is read.
const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const source = DirectoryAccounts.fromRealm(realm)
// The other organization reads the same kind of directory. Its attribute names differ in case.
const target = new DirectoryAccounts({name: 'ikinci-kurum', key: 'entryUUID', fields: {username: 'UID', firstName: 'givenName', lastName: 'SN', email: 'MAIL'}})

const AYSE = '7f1c2a40-0b6d-4c1e-9a52-3d1f0e6a9b11'
const AYSE_OTHER = '9a3e5b10-4c2d-4e8f-b1a6-2f7c8d9e0a33'
const MEHMET = '0c9e7d55-6a2b-4f30-8e1d-5b7a2c4f8e22'

// Two different people share one email. Their stable keys differ.
const sample = () => [
  {entryUUID: AYSE, uid: 'ayse.kaya', givenName: 'Ayşe', sn: 'Kaya', mail: 'ortak@deneme.example', memberOf: 'cn=idpass-admin,dc=deneme'},
  {entryUUID: AYSE_OTHER, uid: 'ayse.kaya2', givenName: 'Ayşe', sn: 'Kaya', mail: 'ortak@deneme.example'},
  {entryUUID: MEHMET, uid: 'mehmet.yilmaz', givenName: 'Mehmet', sn: 'Yılmaz', mail: 'mehmet@deneme.example'},
]
const roles = {[AYSE]: ['okuma'], [AYSE_OTHER]: [], [MEHMET]: ['okuma', 'yazma']}

test('ID-P345-A örnek dizin ayrı kuruma gidip döner: kalıcı kimlik ve roller kaynakla tutar', () => {
  const result = rehearseDirectoryMove({entries: sample(), from: source, to: target, roles})
  assert.equal(result.from, 'kurum-dizini')
  assert.equal(result.to, 'ikinci-kurum')
  assert.deepEqual(result.people.map(person => person.key), [AYSE, AYSE_OTHER, MEHMET])
  for (const entry of sample()) {
    const person = result.people.find(item => item.key === entry.entryUUID)
    assert.deepEqual(person.account, source.map(entry).account, 'the account comes back the same')
    assert.deepEqual(person.roles, [...roles[entry.entryUUID]].sort(), 'the roles come back the same')
  }
  // The target copy is written with the target organization's own attribute names.
  assert.deepEqual(Object.keys(result.copy[0]).sort(), ['MAIL', 'SN', 'UID', 'entryUUID', 'givenName'])
  // Only the allowed fields travel. A directory group never moves with the person.
  assert.equal(JSON.stringify(result).includes('idpass-admin'), false)
  assert.ok(Object.isFrozen(result.people[0]))
})

test('ID-P345-B aynı e-posta farklı kişileri birleştirmez, bozuk aktarım reddedilir', () => {
  const result = rehearseDirectoryMove({entries: sample(), from: source, to: target, roles})
  const shared = result.people.filter(person => person.account.email === 'ortak@deneme.example')
  assert.equal(shared.length, 2, 'the same email stays two people')
  assert.notEqual(shared[0].key, shared[1].key)
  assert.deepEqual(shared.map(person => person.roles), [['okuma'], []])

  // A copy keyed by email would merge them. The rehearsal refuses a sample with a repeated key.
  const repeated = sample()
  repeated[1].entryUUID = AYSE
  assert.throws(() => rehearseDirectoryMove({entries: repeated, from: source, to: target, roles}), /Aynı kalıcı anahtar/)
  // A target that drops a field cannot bring the person back the same.
  const partial = new DirectoryAccounts({name: 'eksik-kurum', key: 'entryUUID', fields: {username: 'uid', firstName: 'givenName'}})
  assert.throws(() => rehearseDirectoryMove({entries: sample(), from: source, to: partial, roles}), /Aktarım kaynakla tutmuyor/)
  // A role for a person outside the sample, or a missing role list, is refused.
  assert.throws(() => rehearseDirectoryMove({entries: sample(), from: source, to: target, roles: {...roles, 'baska-kisi': ['okuma']}}), /Geçersiz rol eşlemesi/)
  const {[MEHMET]: _, ...missing} = roles
  assert.throws(() => rehearseDirectoryMove({entries: sample(), from: source, to: target, roles: missing}), /Geçersiz rol eşlemesi/)
  assert.throws(() => rehearseDirectoryMove({entries: sample(), from: source, to: source, roles}), /ayrı bir kurum/)
})
