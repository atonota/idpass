import test from 'node:test'
import assert from 'node:assert/strict'
import {execFileSync, spawnSync} from 'node:child_process'
import {randomBytes, randomUUID} from 'node:crypto'
import {chmodSync, copyFileSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {fileURLToPath} from 'node:url'
import {KEYCLOAK_IMAGE} from '../cluster.mjs'

// ID-P318 (IP-P23): package sdk/go as the distributed Go module github.com/atonota/idpass/sdk/go@v0.1.0,
// install it into a clean Go project with `go get` (no replace directive, no copied SDK source),
// and test a real HTTPS Go server against a real Keycloak server.
// Keycloak runs in a throwaway container on an isolated Docker network. Every realm, person and
// password is generated for this single run only. No real account or customer data is used.

const IMAGE = process.env.IDPASS_KEYCLOAK_IMAGE || KEYCLOAK_IMAGE
const GO_IMAGE = process.env.IDPASS_P318_GO_IMAGE || 'golang:1.26-alpine'
const SDK_VERSION = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version
const SDK_TAG = `v${SDK_VERSION}`
const REALM = 'id-p318'
const FOREIGN_REALM = 'id-p318-foreign'
const CLIENT = 'go-demo'
const KC_HOST = 'kc.idpass.test'
const APP_HOST = 'app.idpass.test'
const ISSUER = `https://${KC_HOST}:8443/realms/${REALM}`
const FOREIGN_ISSUER = `https://${KC_HOST}:8443/realms/${FOREIGN_REALM}`
const CALLBACKS = [`https://${APP_HOST}:9443/callback`, `https://${APP_HOST}:9444/callback`]

function resolveDockerEnv() {
  const env = {...process.env}
  if (!env.DOCKER_HOST) {
    const ctx = spawnSync('docker', ['context', 'inspect', '--format', '{{.Endpoints.docker.Host}}'], {
      encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 10000,
    })
    const host = ctx.status === 0 ? ctx.stdout.trim() : ''
    if (host.startsWith('unix:///')) {
      env.DOCKER_HOST = host
      delete env.DOCKER_CONTEXT
    }
  }
  return env
}

const baseDockerEnv = resolveDockerEnv()
const dockerReady = spawnSync('docker', ['info'], {env: baseDockerEnv, stdio: 'ignore', timeout: 20000}).status === 0

function realmFile(realmName, users, theme) {
  return {
    realm: realmName, enabled: true, sslRequired: 'all', ...(theme ? {loginTheme: 'identity'} : {}),
    clients: [{
      clientId: CLIENT, publicClient: true, standardFlowEnabled: true, directAccessGrantsEnabled: false,
      implicitFlowEnabled: false, redirectUris: CALLBACKS, webOrigins: [],
      attributes: {'pkce.code.challenge.method': 'S256'},
    }],
    users: users.map(({id, name, password}) => ({
      id, username: name, enabled: true, emailVerified: true, email: `${name}@idpass.test`,
      firstName: name, lastName: 'Deneme', credentials: [{type: 'password', value: password, temporary: false}],
    })),
  }
}

// Packs /trial/sdk into a Go module proxy layout (/tmp/goproxy/<module>/@v/v0.1.0.{info,mod,zip})
// so the clean project installs github.com/atonota/idpass/sdk/go@v0.1.0 via GOPROXY after /trial/sdk is deleted.
const packagerSource = String.raw`package main

import (
	"archive/zip"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

func main() {
	sdkDir, proxyRoot, modPath, version := os.Args[1], os.Args[2], os.Args[3], os.Args[4]
	modBytes, err := os.ReadFile(filepath.Join(sdkDir, "go.mod"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "sdk/go missing go.mod: %v\n", err)
		os.Exit(1)
	}
	vDir := filepath.Join(proxyRoot, filepath.FromSlash(modPath), "@v")
	if err := os.MkdirAll(vDir, 0o755); err != nil {
		panic(err)
	}
	if err := os.WriteFile(filepath.Join(vDir, "list"), []byte(version+"\n"), 0o644); err != nil {
		panic(err)
	}
	info, _ := json.Marshal(map[string]string{"Version": version, "Time": "2026-12-24T00:00:00Z"})
	if err := os.WriteFile(filepath.Join(vDir, version+".info"), info, 0o644); err != nil {
		panic(err)
	}
	if err := os.WriteFile(filepath.Join(vDir, version+".mod"), modBytes, 0o644); err != nil {
		panic(err)
	}
	zf, err := os.Create(filepath.Join(vDir, version+".zip"))
	if err != nil {
		panic(err)
	}
	zw := zip.NewWriter(zf)
	entries, err := os.ReadDir(sdkDir)
	if err != nil {
		panic(err)
	}
	prefix := modPath + "@" + version + "/"
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(sdkDir, entry.Name()))
		if err != nil {
			panic(err)
		}
		w, err := zw.Create(prefix + entry.Name())
		if err != nil {
			panic(err)
		}
		if _, err := w.Write(data); err != nil {
			panic(err)
		}
	}
	if err := zw.Close(); err != nil {
		panic(err)
	}
	if err := zf.Close(); err != nil {
		panic(err)
	}
}
`

function makeCertificates(dir) {
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
    '-subj', '/CN=idpass-p318-ca', '-addext', 'basicConstraints=critical,CA:TRUE',
    '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
    '-keyout', join(dir, 'ca.key'), '-out', join(dir, 'ca.pem')], {stdio: 'ignore'})
  for (const [name, host] of [['kc', KC_HOST], ['app', APP_HOST]]) {
    const ext = join(dir, `${name}.ext`)
    const csr = join(dir, `${name}.csr`)
    writeFileSync(ext, `subjectAltName=DNS:${host}\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n`)
    execFileSync('openssl', ['req', '-newkey', 'rsa:2048', '-nodes', '-subj', `/CN=${host}`,
      '-keyout', join(dir, `${name}.key`), '-out', csr], {stdio: 'ignore'})
    execFileSync('openssl', ['x509', '-req', '-in', csr, '-CA', join(dir, 'ca.pem'), '-CAkey', join(dir, 'ca.key'),
      '-CAcreateserial', '-days', '1', '-extfile', ext, '-out', join(dir, `${name}.crt`)], {stdio: 'ignore'})
    chmodSync(join(dir, `${name}.key`), 0o644)
    chmodSync(join(dir, `${name}.crt`), 0o644)
  }
  chmodSync(join(dir, 'ca.pem'), 0o644)
}

let report = null
let trialFailure = null
let run = null

test.before(() => {
  if (!dockerReady) return
  const work = mkdtempSync(join(tmpdir(), 'idpass-p318-'))
  const dockerCfg = join(work, 'docker-cfg')
  mkdirSync(dockerCfg, {recursive: true, mode: 0o700})
  writeFileSync(join(dockerCfg, 'config.json'), '{}')
  const dockerEnv = {...baseDockerEnv, DOCKER_CONFIG: dockerCfg}
  const docker = (args, options = {}) => execFileSync('docker', args, {
    encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], env: dockerEnv, ...options,
  })

  const tag = randomBytes(4).toString('hex')
  const network = `idpass-p318-${tag}`
  const kc = `idpass-p318-kc-${tag}`
  const go = `idpass-p318-go-${tag}`
  run = {work, network, kc, go, dockerEnv}

  const users = ['alice', 'bob'].map(name => ({id: randomUUID(), name, password: randomBytes(18).toString('base64url')}))
  const mallory = {id: randomUUID(), name: 'mallory', password: randomBytes(18).toString('base64url')}

  const certDir = join(work, 'certs')
  const importDir = join(work, 'import')
  const trialDir = join(work, 'trial')
  const sdkCopy = join(trialDir, 'sdk')
  const packDir = join(trialDir, 'pack')
  const appDir = join(trialDir, 'app')
  for (const dir of [certDir, importDir, sdkCopy, packDir, appDir]) mkdirSync(dir, {recursive: true, mode: 0o755})
  chmodSync(importDir, 0o755)

  makeCertificates(certDir)
  for (const file of ['ca.pem', 'app.crt', 'app.key']) copyFileSync(join(certDir, file), join(trialDir, file))

  const theme = spawnSync('docker', ['run', '--rm', '--entrypoint', 'test', IMAGE, '-d', '/opt/keycloak/themes/identity'],
    {env: dockerEnv, stdio: 'ignore'}).status === 0
  writeFileSync(join(importDir, 'id-p318.json'), JSON.stringify(realmFile(REALM, users, theme)))
  writeFileSync(join(importDir, 'id-p318-foreign.json'), JSON.stringify(realmFile(FOREIGN_REALM, [mallory], theme)))
  for (const file of ['id-p318.json', 'id-p318-foreign.json']) chmodSync(join(importDir, file), 0o644)

  const sdkRoot = fileURLToPath(new URL('../sdk/go', import.meta.url))
  for (const name of readdirSync(sdkRoot)) {
    const src = join(sdkRoot, name)
    if (statSync(src).isFile()) copyFileSync(src, join(sdkCopy, name))
  }
  writeFileSync(join(packDir, 'pack.go'), packagerSource)
  copyFileSync(new URL('./id-p318.go', import.meta.url), join(appDir, 'main.go'))

  docker(['network', 'create', network])
  docker(['create', '--name', kc, '--network', network, '--network-alias', KC_HOST,
    '-e', 'JAVA_OPTS_APPEND=-Xmx1024m',
    IMAGE, 'start-dev', '--import-realm',
    '--http-enabled=false', '--https-port=8443',
    '--https-certificate-file=/opt/keycloak/conf/kc.crt', '--https-certificate-key-file=/opt/keycloak/conf/kc.key'])
  for (const file of ['kc.crt', 'kc.key']) docker(['cp', join(certDir, file), `${kc}:/opt/keycloak/conf/${file}`])
  docker(['cp', `${importDir}/.`, `${kc}:/opt/keycloak/data/import`])
  docker(['start', kc])
  rmSync(importDir, {recursive: true, force: true})

  const appEnv = {
    SSL_CERT_FILE: '/trial/ca.pem',
    GOWORK: 'off',
    GOMEMLIMIT: '256MiB',
    IDPASS_P318_ISSUER: ISSUER,
    IDPASS_P318_FOREIGN_ISSUER: FOREIGN_ISSUER,
    IDPASS_P318_CLIENT: CLIENT,
    IDPASS_P318_SUBJECTS: JSON.stringify(Object.fromEntries(users.map(u => [u.name, u.id]))),
    IDPASS_P318_ALICE: users[0].password,
    IDPASS_P318_BOB: users[1].password,
    IDPASS_P318_MALLORY: mallory.password,
  }
  const script = [
    'set -e',
    `go run /trial/pack/pack.go /trial/sdk /tmp/goproxy github.com/atonota/idpass/sdk/go ${SDK_TAG}`,
    'rm -rf /trial/sdk /trial/pack',
    'cd /trial/app',
    'go mod init trial/id-p318',
    `GOPROXY=file:///tmp/goproxy,https://proxy.golang.org,direct GONOSUMDB="github.com/atonota/idpass/*" go get github.com/atonota/idpass/sdk/go@${SDK_TAG}`,
    'GOPROXY=file:///tmp/goproxy,https://proxy.golang.org,direct GONOSUMDB="github.com/atonota/idpass/*" go mod tidy',
    'go build -o /tmp/id-p318-app .',
    '/tmp/id-p318-app',
  ].join('\n')

  docker(['create', '--name', go, '--network', network, '--add-host', `${APP_HOST}:127.0.0.1`,
    ...Object.keys(appEnv).flatMap(name => ['-e', name]),
    GO_IMAGE, 'sh', '-c', script], {env: {...dockerEnv, ...appEnv}})
  docker(['cp', `${trialDir}/.`, `${go}:/trial`])
  const out = spawnSync('docker', ['start', '-a', go], {env: dockerEnv, encoding: 'utf8', timeout: 600000})
  const line = (out.stdout || '').split('\n').find(l => l.startsWith('ID-P318 '))
  if (!line) {
    const logs = spawnSync('docker', ['logs', '--tail', '40', kc], {env: dockerEnv, encoding: 'utf8'})
    trialFailure = `Go trial failed (exit ${out.status})\n${(out.stdout || '').slice(-4000)}\n${(out.stderr || '').slice(-4000)}\n${logs.stdout || ''}${logs.stderr || ''}`
    return
  }
  report = {...JSON.parse(line.slice('ID-P318 '.length)), image: IMAGE, goImage: GO_IMAGE, theme, sdk: SDK_TAG}
  console.log(`ID-P318 evidence: ${JSON.stringify(report)}`)
})

test.after(() => {
  if (!run) return
  spawnSync('docker', ['rm', '-f', run.go, run.kc], {env: run.dockerEnv, stdio: 'ignore'})
  spawnSync('docker', ['network', 'rm', run.network], {env: run.dockerEnv, stdio: 'ignore'})
  rmSync(run.work, {recursive: true, force: true})
})

const skip = !dockerReady && 'Docker is not reachable, real Keycloak not run'

test('ID-P318-A: temiz projeye kurulan sdk/go gerçek Keycloak girişinden sonra korumalı istekte doğrulanmış kimliği okur', {skip}, () => {
  assert.equal(trialFailure, null, trialFailure ?? '')
  assert.equal(report.sdkBuild.found, true, 'sdk/go modülü bağımlılık olarak kurulmuş olmalı')
  assert.equal(report.sdkBuild.path, 'github.com/atonota/idpass/sdk/go')
  assert.equal(report.sdkBuild.version, SDK_TAG)
  assert.equal(report.sdkBuild.replaced, false, 'replace yönergesi olmadan dağıtılan modül kurulmalı')

  for (const name of ['alice', 'bob']) {
    const journey = report[name]
    assert.equal(journey.before.status, 401, `${name}: girişten önce korumalı istek kapalı olmalı`)
    assert.equal(journey.before.cacheControl, 'no-store')
    assert.equal(journey.pkceS256, true)
    assert.equal(journey.hasNonce, true)
    assert.equal(journey.hasState, true)
    assert.equal(journey.keycloak, 'returned', `${name}: gerçek Keycloak dönüş adresine yönlendirmeli`)
    assert.equal(journey.callbackStatus, 303)
    assert.equal(journey.callbackLocation, '/me')

    for (const cookieKey of ['loginCookie', 'sessionCookie']) {
      assert.deepEqual(journey[cookieKey], {
        present: true, secure: true, httpOnly: true, sameSiteLax: true, rootPath: true, noDomain: true, opaque: true,
      }, `${name}: ${cookieKey} güvenli ve opak olmalı`)
    }

    for (const step of ['first', 'second']) {
      assert.equal(journey[step].status, 200, `${name}: ${step} korumalı istek açık olmalı`)
      assert.equal(journey[step].cacheControl, 'no-store')
      assert.equal(journey[step].iss, ISSUER)
      assert.equal(journey[step].sub, report.subjects[name], `${name}: doğrulanmış Keycloak kimliği okunmalı`)
    }
  }
  assert.equal(report.aliceAfterBob.status, 200)
  assert.equal(report.aliceAfterBob.sub, report.subjects.alice, 'bob girdikten sonra alice kendi oturumunu korur')
})

test('ID-P318-B: yanlış sağlayıcı yanıtı ve geçersiz oturum istekleri reddedilir', {skip}, () => {
  assert.equal(trialFailure, null, trialFailure ?? '')

  assert.notEqual(report.wrongPassword.keycloak, 'returned', 'yanlış parola dönüş kodu üretmez')
  assert.equal(report.wrongPassword.afterFail.status, 401)

  assert.equal(report.foreignIssuer.returnedToApp, true, 'yabancı Keycloak alanı dönüş adresine geldi')
  assert.equal(report.foreignIssuer.hasForeignIss, true)
  assert.equal(report.foreignIssuer.callback, 401, 'yabancı sağlayıcı iss yanıtı reddedilmeli')
  assert.equal(report.foreignIssuer.me, 401)

  assert.equal(report.foreignCode.callback, 401, 'başka sağlayıcıdan alınan yetkilendirme kodu reddedilmeli')
  assert.equal(report.foreignCode.me, 401)

  assert.equal(report.providerError.callback, 401, 'sağlayıcı hata yanıtı reddedilmeli')
  assert.equal(report.providerError.me, 401)

  assert.equal(report.wrongState.callback, 401, 'uyuşmayan state yanıtı reddedilmeli')
  assert.equal(report.wrongState.me, 401)

  assert.equal(report.providerToken.valid.callback, 303, 'doğrulama vekili sağlam yanıtta çalışmalı')
  assert.equal(report.providerToken.valid.me.status, 200)
  for (const fault of ['tamper-id-token', 'tamper-access-token', 'missing-id-token']) {
    assert.equal(report.providerToken[fault].callback, 401, `${fault}: bozuk sağlayıcı jeton yanıtı reddedilmeli`)
    assert.equal(report.providerToken[fault].me.status, 401, `${fault}: korumalı istek kapalı kalmalı`)
  }

  assert.equal(report.sessionGuard.forgedMe, 401, 'uydurma oturum çerezi reddedilmeli')
  assert.equal(report.sessionGuard.getLogout, 405, 'GET ile çıkış kabul edilmemeli')
  assert.equal(report.sessionGuard.postLogout, 204)
  assert.equal(report.sessionGuard.afterLogout, 401)
  assert.equal(report.sessionGuard.hadOldCookie, true)
  assert.equal(report.sessionGuard.restoredCookieMe, 401, 'kapatılan oturum çerezi tekrar çalışmamalı')
  assert.equal(report.sessionGuard.replayCallback, 401, 'kullanılmış Keycloak dönüş bağlantısı tekrar çalışmamalı')
  assert.equal(report.sessionGuard.afterReplayMe, 401)
})
