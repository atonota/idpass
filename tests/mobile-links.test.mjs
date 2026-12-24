import test from 'node:test'
import assert from 'node:assert/strict'
import {mkdtempSync, readFileSync, rmSync} from 'node:fs'
import {join} from 'node:path'
import {tmpdir} from 'node:os'
import {links, writeLinks} from '../sdk/mobile/links.mjs'

const profile = {
  callback: 'https://trial.example.com/app/return',
  appleId: 'ABCD123456.dev.example.ios',
  androidId: 'dev.example.test',
  certificate: Array(32).fill('88').join(':'),
}

test('IP-P17 P18 P19: bind each app to the registered callback', t => {
  const root = mkdtempSync(join(tmpdir(), 'idpass-links-'))
  t.after(() => rmSync(root, {recursive: true, force: true}))
  const dest = join(root, 'app')
  writeLinks(profile, dest)
  const read = name => readFileSync(join(dest, name), 'utf8')
  const apple = JSON.parse(read('.well-known/apple-app-site-association'))
  assert.deepEqual(apple.applinks.details, [{appIDs: [profile.appleId], components: [{'/': '/app/return'}]}])
  const [android] = JSON.parse(read('.well-known/assetlinks.json'))
  assert.deepEqual(android.target, {
    namespace: 'android_app', package_name: profile.androidId, sha256_cert_fingerprints: [profile.certificate],
  })
  assert.equal(android.relation[0], 'delegate_permission/common.handle_all_urls')
  assert.match(read('AndroidManifest.xml'), /android:host="trial.example.com" android:path="\/app\/return"/)
  assert.match(read('App.entitlements'), /applinks:trial.example.com/)
  assert.throws(() => writeLinks(profile, dest), {code: 'EEXIST'})
})

test('reject wildcard, unregistered path shapes, credentials and invalid signatures', () => {
  for (const callback of [
    'http://host.tld/login', 'https://*.example.com/login', 'https://host.tld/', 'https://host.tld/a/*',
    'https://host.tld/a/../b', 'https://host.tld:333/return', 'https://host.tld/%2f', 'https://host.tld/login?code=abc',
    'https://host.tld/auth#secret', 'https://user@host.tld/auth', 'https://host.tld/return"'
  ]) assert.throws(() => links({...profile, callback}))
  for (const invalid of [{appleId: 'short'}, {androidId: '*'}, {certificate: '88:88'}, {secret: 'private'}]) {
    assert.throws(() => links({...profile, ...invalid}))
  }
})
