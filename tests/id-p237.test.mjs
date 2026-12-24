import assert from 'node:assert/strict'
import {execFileSync} from 'node:child_process'
import {mkdtempSync, rmSync, writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {after, test} from 'node:test'
import {pathToFileURL} from 'node:url'

const project = mkdtempSync(join(tmpdir(), 'id-p237-'))
after(() => rmSync(project, {recursive: true, force: true}))
function npm(cwd, ...args) {
  return execFileSync('npm', [...args, '--offline', '--ignore-scripts', '--no-audit', '--no-fund'],
    {cwd, encoding: 'utf8'})
}
const [pack] = JSON.parse(npm(new URL('../', import.meta.url), 'pack', '--pack-destination', project, '--json'))
writeFileSync(join(project, 'package.json'), '{"private":true}')
// The test injects the provider instead of downloading keycloak-js.
npm(project, 'install', '--legacy-peer-deps', './' + pack.filename)
const entry = join(project, 'app.mjs')
writeFileSync(entry, `
  export {createLogin} from '@atonota/idpass/sdk/bootstrap'
  export {createLoginButton} from '@atonota/idpass/sdk/button'
  export {ProtectedPage} from '@atonota/idpass'
`)
const {createLogin, createLoginButton, ProtectedPage} = await import(pathToFileURL(entry))

const origin = 'https://portal.example'
const config = {clientId: 'portal', issuer: 'https://pass.idpass.dev/realms/demo', redirectUri: origin + '/cb'}

function site() {
  const items = new Map()
  const storage = {
    getItem: key => items.get(key) ?? null,
    setItem: (key, value) => items.set(key, value),
    removeItem: key => items.delete(key),
  }
  const redirects = [], opened = []
  const location = {href: origin + '/profile', pathname: '/profile', replace: url => opened.push(url)}
  class Provider {
    constructor({url, realm, clientId}) {
      Object.assign(this, {authServerUrl: url, realm, clientId})
    }
    init() {
      const params = new URLSearchParams(new URL(location.href).hash.slice(1))
      if (params.has('error')) return Promise.reject({error: 'access_denied'})
      if (!params.has('code')) return false
      const claims = {iss: config.issuer, sub: 'demo', exp: Math.floor(Date.now() / 1000) + 300}
      this.authenticated = true
      this.token = 'test-session'
      this.tokenParsed = {...claims, azp: this.clientId, email_verified: true}
      this.idTokenParsed = {...claims, aud: this.clientId}
      return true
    }
    async updateToken() { return false }
    login({redirectUri}) { redirects.push(redirectUri) }
  }
  const login = createLogin(Provider, {
    origin, location, storage, screens: ['/profile'], fetch: async () => Response.json(config),
  })
  const document = {createElement: () => Object.assign(new EventTarget(), {
    setAttribute() {}, removeAttribute() {},
  })}
  const button = createLoginButton({login: () => login('portal')}, {document})
  return {button, login, location, redirects, opened}
}

test('ID-P237 A girişten sonra korumalı profil açılır', async () => {
  const {button, login, location, redirects, opened} = site()
  await button.start()
  assert.deepEqual(redirects, [config.redirectUri])
  assert.deepEqual(opened, [])
  Object.assign(location, {href: config.redirectUri + '#state=test&code=ok', pathname: '/cb'})
  const client = await login('portal')
  assert.deepEqual(opened, [origin + '/profile'])
  assert.deepEqual(redirects, [config.redirectUri])
  const page = new ProtectedPage(client, async () => 'Profil', {path: '/profile'})
  assert.equal(await page.open(), 'Profil')
})

test('ID-P237 B iptalden sonra düğme yeniden giriş başlatır', async () => {
  const {button, login, location, redirects, opened} = site()
  await button.start()
  Object.assign(location, {href: config.redirectUri + '#state=test&error=access_denied', pathname: '/cb'})
  const client = await login('portal')
  assert.equal(client.state.status, 'cancelled')
  assert.equal(button.pending, false)
  assert.deepEqual(redirects, [config.redirectUri])
  location.href = config.redirectUri
  await button.start()
  assert.deepEqual(redirects, [config.redirectUri, config.redirectUri])
  assert.deepEqual(opened, [])
})
