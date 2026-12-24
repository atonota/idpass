import {execFileSync} from 'node:child_process'
import {createHash, generateKeyPairSync} from 'node:crypto'
import {copyFileSync, mkdirSync, readdirSync, readFileSync, unlinkSync, writeFileSync} from 'node:fs'
import {dirname, join} from 'node:path'
import {fileURLToPath} from 'node:url'
import {REALM, startProvider} from './provider.mjs'

export {REALM}
const root = dirname(fileURLToPath(import.meta.resolve('@atonota/idpass')))

function keyedExtension({publicKey} = generateKeyPairSync('rsa', {modulusLength: 2048})) {
  const der = publicKey.export({type: 'spki', format: 'der'})
  const id = [...createHash('sha256').update(der).digest('hex').slice(0, 32)]
    .map(c => String.fromCharCode('a'.charCodeAt(0) + parseInt(c, 16))).join('')
  return {id, key: der.toString('base64')}
}

function writeExtension(dir, {name, key, config}) {
  writeFileSync(join(dir, 'manifest.json'), JSON.stringify({
    manifest_version: 3, name, version: '0.0.1', key,
    permissions: ['identity'], host_permissions: ['http://127.0.0.1/*'],
    background: {service_worker: 'worker.mjs', type: 'module'},
  }))
  writeFileSync(join(dir, 'config.mjs'), `export const {authServerUrl, realm, clientId, registered} = ${JSON.stringify(config)}\n`)
  for (const file of ['adapter.mjs', 'worker.mjs']) {
    copyFileSync(new URL(file, import.meta.url), join(dir, file))
  }
  writeFileSync(join(dir, 'page.html'), '<!doctype html><meta charset="utf-8"><title>ID-P303</title>')
  mkdirSync(join(dir, 'idpass'))
  for (const file of readdirSync(root).filter(name => name.endsWith('.mjs'))) {
    copyFileSync(join(root, file), join(dir, 'idpass', file))
  }
}

function pack(binary, extension, work, privateKey) {
  const keyPath = join(work, 'trial.pem')
  writeFileSync(keyPath, privateKey.export({type: 'pkcs8', format: 'pem'}), {flag: 'wx', mode: 0o600})
  try {
    execFileSync(binary, ['--headless=new', `--user-data-dir=${join(work, 'pack-profile')}`,
      `--pack-extension=${extension.dir}`, `--pack-extension-key=${keyPath}`], {timeout: 15000})
    const crx = readFileSync(extension.dir + '.crx')
    if (crx.length < 12 || crx.toString('ascii', 0, 4) !== 'Cr24' || crx.readUInt32LE(4) !== 3 ||
        12 + crx.readUInt32LE(8) >= crx.length) {
      throw new Error('Tarayıcı geçerli bir CRX3 paketi oluşturamadı.')
    }
  } finally {
    unlinkSync(keyPath)
  }
}

export async function createTrial(work, binary) {
  const keys = generateKeyPairSync('rsa', {modulusLength: 2048})
  const a = keyedExtension(keys), b = keyedExtension()
  const returnA = `https://${a.id}.chromiumapp.org/auth/callback`
  const returnB = `https://${b.id}.chromiumapp.org/auth/callback`
  // Keycloak stand-in: each client has exactly one registered redirect URI.
  const provider = await startProvider({
    'idpass-ext-a': {redirectUri: returnA, subject: 'user-p303-a'},
    'idpass-ext-b': {redirectUri: 'https://not-registered.example.test/callback', subject: 'user-p303-b'},
  })
  try {
    const authServerUrl = `http://127.0.0.1:${provider.port}`
    for (const [ext, name, clientId] of [[a, 'a', 'idpass-ext-a'], [b, 'b', 'idpass-ext-b']]) {
      ext.dir = join(work, name)
      mkdirSync(ext.dir)
      // Only extension A is in the redirect registry. B uses the same registry and must be refused.
      writeExtension(ext.dir, {name: `ID-P303 ${name}`, key: ext.key,
        config: {authServerUrl, realm: REALM, clientId, registered: {[a.id]: returnA}}})
    }
    pack(binary, a, work, keys.privateKey)
    return {a, b, returnA, returnB, provider, authServerUrl}
  } catch (error) {
    provider.server.close()
    throw error
  }
}
