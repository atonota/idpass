import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {Idpass} from '@atonota/idpass'
import {KeycloakAdmin} from '@atonota/idpass/alerts'
import {facebookSetup, facebookRecords} from '../providers/facebook.mjs'
import {linkedinSetup, linkedinRecords} from '../providers/linkedin.mjs'
import {twitterSetup, twitterRecords} from '../providers/twitter.mjs'

const text = readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8')
const realm = JSON.parse(text)
const authServerUrl = 'http://localhost:8080'
const returnTo = 'http://localhost:5173/'

const social = [
  {alias: 'facebook', setup: facebookSetup, records: facebookRecords, env: 'FACEBOOK'},
  {alias: 'linkedin', setup: linkedinSetup, records: linkedinRecords, env: 'LINKEDIN'},
  {alias: 'twitter', setup: twitterSetup, records: twitterRecords, env: 'TWITTER'},
]

// Stands in for Keycloak's own placeholder step during --import-realm.
// `${NAME:default}` takes the variable or the default. `${NAME}` stays as written when the variable is missing.
function resolve(value, env) {
  return value.replace(/\$\{(?!vault\.)([A-Z0-9_]+)(?::([^}]*))?\}/g, (whole, name, fallback) =>
    env[name] ?? fallback ?? whole)
}

// The realm as a clean Keycloak would hold it after import with the given variables.
function imported(env) {
  return JSON.parse(resolve(text, env), (key, value) => key === 'enabled' && typeof value === 'string' ? value === 'true' : value)
}

// KeycloakAdmin is the real production reader. Only its fetch reads the imported realm.
function adminFor(realmAfterImport) {
  return new KeycloakAdmin({
    url: authServerUrl, realm: realm.realm, token: async () => 'test-yonetici',
    fetch: async url => {
      const alias = decodeURIComponent(String(url).split('/identity-provider/instances/')[1] ?? '')
      const record = realmAfterImport.identityProviders.find(item => item.alias === alias)
      return record ? Response.json(record) : new Response('{"error":"not found"}', {status: 404})
    },
  })
}

function idpassFor(realmAfterImport) {
  const admin = adminFor(realmAfterImport)
  const client = {authServerUrl, realm: realm.realm, clientId: 'idpass-local', authenticated: false, init: async () => false, login: async () => {}}
  const all = async () => (await Promise.all(social.map(item => item.records(admin)))).flat()
  return new Idpass(client, {returnTo, identityProviders: all})
}

test('ID-P266 kurulum dosyası üç sağlayıcı tanımını birer kez taşır', () => {
  for (const item of social) {
    const found = realm.identityProviders.filter(record => record.alias === item.alias)
    assert.equal(found.length, 1, item.alias + ' appears once in keycloak.json')
    assert.deepEqual(found[0], JSON.parse(JSON.stringify(item.setup())))
    assert.equal(found[0].enabled, '${IDPASS_' + item.env + '_ENABLED:false}')
    assert.equal(found[0].config.clientId, '${IDPASS_' + item.env + '_CLIENT_ID}')
    assert.match(found[0].config.clientSecret, /^\$\{vault\.idpass_[a-z]+_client_secret\}$/)
  }
})

test('ID-P266-A temiz kurulumda ayarlanan bağlantılar birer kez görünür', async () => {
  const env = {
    IDPASS_FACEBOOK_ENABLED: 'true', IDPASS_FACEBOOK_CLIENT_ID: 'deneme-facebook',
    IDPASS_LINKEDIN_ENABLED: 'true', IDPASS_LINKEDIN_CLIENT_ID: 'deneme-linkedin',
    IDPASS_TWITTER_ENABLED: 'true', IDPASS_TWITTER_CLIENT_ID: 'deneme-twitter',
  }
  const auth = idpassFor(imported(env))
  assert.deepEqual(await auth.identityProviders(), [
    {label: 'Facebook', action: 'idp:facebook'},
    {label: 'LinkedIn', action: 'idp:linkedin'},
    {label: 'X (Twitter)', action: 'idp:twitter'},
  ])
  auth.close()
})

test('ID-P266-B ayarı eksik sağlayıcı açılmaz ve gizli bilgi kurulum dosyasına girmez', async () => {
  // Facebook is switched on but has no client id. LinkedIn has a client id but is not switched on.
  const env = {IDPASS_FACEBOOK_ENABLED: 'true', IDPASS_LINKEDIN_CLIENT_ID: 'deneme-linkedin', IDPASS_TWITTER_ENABLED: 'true', IDPASS_TWITTER_CLIENT_ID: 'deneme-twitter'}
  const auth = idpassFor(imported(env))
  assert.deepEqual(await auth.identityProviders(), [{label: 'X (Twitter)', action: 'idp:twitter'}])
  await assert.rejects(auth.loginWith('idp:facebook'), /Sağlayıcı kullanılamıyor/)
  await assert.rejects(auth.loginWith('idp:linkedin'), /Sağlayıcı kullanılamıyor/)
  auth.close()

  // A clean setup with no variables offers none of the three.
  const clean = idpassFor(imported({}))
  assert.deepEqual(await clean.identityProviders(), [])
  clean.close()

  // Secrets come only from the Keycloak vault. No secret value is written into the setup file.
  for (const item of social) {
    const record = realm.identityProviders.find(entry => entry.alias === item.alias)
    for (const [key, value] of Object.entries(record.config)) {
      if (/secret|key|password/i.test(key)) assert.match(value, /^\$\{vault\.[a-z_]+\}$/, item.alias + '.' + key)
    }
  }
})
