// ID-P216 (IP-B04): the same idpass image serves the admin screen only on the private network.
// A: an authorized admin opens the admin screen and admin API from the private network.
// B: the public entrance does not serve the admin screen or admin API. The customer path stays open.
// Both tests build the real image from the Dockerfile and run it on two isolated Docker networks.
// They need local Docker and run only when IDPASS_P216_SERVERS=1 is set.
// Without servers the tests are skipped. A skipped test is not a passed trial.
// The networks are local trial networks. A real data center network and DNS are not verified here.
import test, {after, before} from 'node:test'
import assert from 'node:assert/strict'
import {execFile} from 'node:child_process'
import {randomBytes} from 'node:crypto'
import {fileURLToPath} from 'node:url'
import {promisify} from 'node:util'

const run = promisify(execFile)
const ROOT = fileURLToPath(new URL('..', import.meta.url))
const ENABLED = process.env.IDPASS_P216_SERVERS === '1'
const PREFIX = `p216-${randomBytes(3).toString('hex')}`
const IMAGE = process.env.IDPASS_P216_KEYCLOAK_IMAGE ?? `idpass-keycloak:${PREFIX}`
const CLIENT_IMAGE = 'alpine:3'
const NET = Object.freeze({public: `${PREFIX}-genel`, private: `${PREFIX}-yonetim`})
const SUBNET = Object.freeze({public: '10.216.32.0/24', private: '10.216.16.0/24'})
const KC = `${PREFIX}-kc`
const ADMIN_USER = 'deneme-yonetici'
const ADMIN_PASSWORD = randomBytes(18).toString('hex')
const SKIP = 'Gerçek sunucu istenmedi. Bu sınama geçmiş sayılmaz.'

async function docker(args, {env = {}, allowFail = false} = {}) {
  try {
    const {stdout} = await run('docker', args, {env: {...process.env, ...env}, maxBuffer: 64 * 1024 * 1024})
    return stdout
  } catch (error) {
    if (allowFail) return null
    throw error
  }
}

// Sends one request from a throwaway client container on the given network.
// The token travels in the environment, so it never appears in a command line.
async function request(network, path, {token, form, host = KC} = {}) {
  const env = {P216_TOKEN: token ?? '', P216_FORM: form ?? ''}
  const script = [
    'set -- -S -q -T 20 -O /tmp/body',
    '[ -n "$P216_TOKEN" ] && set -- "$@" --header "Authorization: Bearer $P216_TOKEN"',
    '[ -n "$P216_FORM" ] && set -- "$@" --post-data "$P216_FORM"',
    `wget "$@" "http://${host}:8080${path}" 2>/tmp/head`,
    'grep -m1 "HTTP/" /tmp/head | awk \'{print $2}\'',
    'echo ---',
    'cat /tmp/body 2>/dev/null || true',
  ].join('\n')
  const out = await docker(['run', '--rm', '--network', network, '-e', 'P216_TOKEN', '-e', 'P216_FORM',
    CLIENT_IMAGE, 'sh', '-c', script], {env})
  const [status, ...body] = out.split('\n---\n')
  return {status: Number(status.trim()) || 0, body: body.join('\n---\n')}
}

async function adminToken(network) {
  const form = new URLSearchParams({grant_type: 'password', client_id: 'admin-cli',
    username: ADMIN_USER, password: ADMIN_PASSWORD}).toString()
  const response = await request(network, '/realms/master/protocol/openid-connect/token', {form})
  assert.equal(response.status, 200, 'Yönetici oturumu açılmadı.')
  return JSON.parse(response.body).access_token
}

async function cleanup() {
  await docker(['rm', '-f', KC], {allowFail: true})
  for (const net of Object.values(NET)) await docker(['network', 'rm', net], {allowFail: true})
  if (!process.env.IDPASS_P216_KEYCLOAK_IMAGE) await docker(['image', 'rm', IMAGE], {allowFail: true})
}

before(async () => {
  if (!ENABLED) return
  await cleanup()
  if (!process.env.IDPASS_P216_KEYCLOAK_IMAGE) await docker(['build', '-t', IMAGE, ROOT])
  await docker(['network', 'create', '--subnet', SUBNET.public, NET.public])
  await docker(['network', 'create', '--internal', '--subnet', SUBNET.private, NET.private])
  // Only the private subnet may reach the admin paths. The image keeps its own start command.
  await docker(['run', '-d', '--name', KC, '--network', NET.public,
    '-e', `IDPASS_ADMIN_NETWORKS=${SUBNET.private}`,
    '-e', `KC_BOOTSTRAP_ADMIN_USERNAME=${ADMIN_USER}`, '-e', 'KC_BOOTSTRAP_ADMIN_PASSWORD', IMAGE],
  {env: {KC_BOOTSTRAP_ADMIN_PASSWORD: ADMIN_PASSWORD}})
  await docker(['network', 'connect', NET.private, KC])
  const deadline = Date.now() + 480_000
  while (Date.now() < deadline) {
    const ready = await request(NET.public, '/realms/idpass-local/.well-known/openid-configuration')
    if (ready.status === 200) return
    await new Promise(resolve => setTimeout(resolve, 3000))
  }
  throw new Error('Keycloak zamanında açılmadı.')
}, {timeout: 20 * 60_000})

after(async () => { if (ENABLED) await cleanup() }, {timeout: 120_000})

test('ID-P216-A yetkili yönetici yönetim ekranına özel ağdan erişir', {timeout: 5 * 60_000}, async t => {
  if (!ENABLED) { t.skip(SKIP); return }
  const version = (await docker(['exec', KC, '/opt/keycloak/bin/kc.sh', '--version'])).match(/\d+\.\d+\.\d+/)?.[0]
  console.log(`Ortam: ${IMAGE}, Keycloak ${version}, özel ağ ${SUBNET.private}`)
  const screen = await request(NET.private, '/admin/master/console/')
  assert.equal(screen.status, 200)
  assert.match(screen.body, /<html/i)
  const token = await adminToken(NET.private)
  const realm = await request(NET.private, '/admin/realms/idpass-local', {token})
  assert.equal(realm.status, 200)
  assert.equal(JSON.parse(realm.body).realm, 'idpass-local')
  // Without a valid admin session the private network still gets no admin data.
  const anonymous = await request(NET.private, '/admin/realms/idpass-local')
  assert.equal(anonymous.status, 401)
})

test('ID-P216-B genel giriş adresi yönetim ekranını sunmaz', {timeout: 5 * 60_000}, async t => {
  if (!ENABLED) { t.skip(SKIP); return }
  // The customer path on the same install stays open on the public network.
  const customer = await request(NET.public, '/realms/idpass-local/.well-known/openid-configuration')
  assert.equal(customer.status, 200)
  assert.equal(JSON.parse(customer.body).issuer.endsWith('/realms/idpass-local'), true)
  for (const path of ['/admin/', '/admin/master/console/', '/admin/realms/idpass-local']) {
    const response = await request(NET.public, path)
    assert.equal(response.status, 404, path)
    assert.doesNotMatch(response.body, /idpass-local|<html/i, path)
  }
  // Disguised spellings. Keycloak rejects some of them with 400 before routing. None shows the screen.
  for (const path of ['/admin//master/console/', '/%61dmin/master/console/', '/Admin/master/console/',
    '/admin;x=1/master/console/', '/realms/../admin/master/console/']) {
    const response = await request(NET.public, path)
    assert.ok([400, 404].includes(response.status), `${path} ${response.status}`)
    assert.doesNotMatch(response.body, /idpass-local|<html/i, path)
  }
  // Even a valid admin token from the public network gets no admin data.
  const token = await adminToken(NET.public)
  const realm = await request(NET.public, '/admin/realms/idpass-local', {token})
  assert.equal(realm.status, 404)
  assert.doesNotMatch(realm.body, /idpass-local/)
})

test('ID-P216-C izin listesi yoksa başka bir özel ağ da yönetimi açamaz', {timeout: 5 * 60_000}, async t => {
  if (!ENABLED) { t.skip(SKIP); return }
  const isolated = KC + '-default'
  await docker(['run', '-d', '--name', isolated, '--network', NET.public, IMAGE])
  try {
    for (let attempt = 0; attempt < 60; attempt++) {
      const ready = await request(NET.public, '/realms/idpass-local/.well-known/openid-configuration', {host: isolated})
      if (ready.status === 200) {
        const response = await request(NET.public, '/admin/master/console/', {host: isolated})
        assert.equal(response.status, 404)
        return
      }
      await new Promise(resolve => setTimeout(resolve, 2000))
    }
    assert.fail('İkinci deneme sunucusu açılmadı.')
  } finally {
    await docker(['rm', '-f', isolated])
  }
})
