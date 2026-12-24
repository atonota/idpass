import test from 'node:test'
import assert from 'node:assert/strict'
import {execFileSync, spawnSync} from 'node:child_process'
import {randomBytes, randomUUID} from 'node:crypto'
import {chmodSync, copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {KEYCLOAK_IMAGE} from '../cluster.mjs'

// ID-P319 (IP-P24): package sdk/java as a jar, install it into a clean Spring Boot app and sign in
// against a real Keycloak with a server-side HTTP session.
// Keycloak runs in a throwaway container on its own Docker network. No production service is used.
// IDPASS_KEYCLOAK_IMAGE may point at the image built from this repository's Dockerfile.

const IMAGE = process.env.IDPASS_KEYCLOAK_IMAGE || KEYCLOAK_IMAGE
const MAVEN_IMAGE = process.env.IDPASS_P319_MAVEN_IMAGE || 'maven:3.9.16-eclipse-temurin-21'
const BOOT = '4.2.1'
const SDK_VERSION = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version
const REALM = 'id-p319'
const CLIENT = 'spring-demo'
const KC_HOST = 'kc.idpass.test'
const ISSUER = `https://${KC_HOST}:8443/realms/${REALM}`
const CALLBACK = 'http://127.0.0.1:8080/login/oauth2/code/idpass'

const docker = (args, options = {}) => execFileSync('docker', args, {encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], ...options})
const dockerReady = spawnSync('docker', ['info'], {stdio: 'ignore', timeout: 20000}).status === 0

function realmFile(users, theme) {
  return {
    realm: REALM, enabled: true, sslRequired: 'external', ...(theme ? {loginTheme: 'identity'} : {}),
    clients: [{
      clientId: CLIENT, publicClient: true, standardFlowEnabled: true, directAccessGrantsEnabled: false,
      implicitFlowEnabled: false, redirectUris: [CALLBACK], webOrigins: [],
      attributes: {'pkce.code.challenge.method': 'S256'},
    }],
    users: users.map(({id, name, password}) => ({
      id, username: name, enabled: true, emailVerified: true, email: `${name}@idpass.test`,
      firstName: name, lastName: 'Deneme', credentials: [{type: 'password', value: password, temporary: false}],
    })),
  }
}

const bom = `<dependencyManagement><dependencies><dependency>
    <groupId>org.springframework.boot</groupId><artifactId>spring-boot-dependencies</artifactId>
    <version>${BOOT}</version><type>pom</type><scope>import</scope>
  </dependency></dependencies></dependencyManagement>`
const deps = (list, scope) => list.map(([group, artifact, version]) => `
    <dependency><groupId>${group}</groupId><artifactId>${artifact}</artifactId>${version ? `<version>${version}</version>` : ''}${scope ? `<scope>${scope}</scope>` : ''}</dependency>`).join('')
const properties = `<properties><maven.compiler.release>17</maven.compiler.release><project.build.sourceEncoding>UTF-8</project.build.sourceEncoding></properties>`

// The SDK is shipped as a jar. The app only sees the installed artifact, never the source file.
const sdkPom = `<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion>
  <groupId>dev.idpass</groupId><artifactId>idpass-java</artifactId><version>${SDK_VERSION}</version>
  ${properties}${bom}
  <dependencies>${deps([
    ['org.springframework.security', 'spring-security-config'],
    ['org.springframework.security', 'spring-security-web'],
    ['org.springframework.security', 'spring-security-oauth2-client'],
    ['jakarta.servlet', 'jakarta.servlet-api'],
  ], 'provided')}
  </dependencies>
</project>`

const appPom = `<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion>
  <groupId>trial</groupId><artifactId>id-p319</artifactId><version>1</version>
  ${properties}${bom}
  <dependencies>${deps([
    ['dev.idpass', 'idpass-java', SDK_VERSION],
    ['org.springframework.boot', 'spring-boot-starter-webmvc'],
    ['org.springframework.boot', 'spring-boot-starter-security-oauth2-client'],
  ])}
  </dependencies>
  <build><finalName>app</finalName><plugins><plugin>
    <groupId>org.springframework.boot</groupId><artifactId>spring-boot-maven-plugin</artifactId><version>${BOOT}</version>
    <executions><execution><goals><goal>repackage</goal></goals></execution></executions>
  </plugin></plugins></build>
</project>`

let report
let run = null

test.before(() => {
  if (!dockerReady) return
  const work = mkdtempSync(join(tmpdir(), 'idpass-p319-'))
  const tag = randomBytes(4).toString('hex')
  const network = `idpass-p319-${tag}`
  const kc = `idpass-p319-kc-${tag}`
  const java = `idpass-p319-java-${tag}`
  run = {work, network, kc, java}
  const users = ['alice', 'bob'].map(name => ({id: randomUUID(), name, password: randomBytes(18).toString('base64url')}))

  const kcDir = join(work, 'kc')
  const importDir = join(work, 'import')
  const appDir = join(work, 'trial')
  const sdkSrc = join(appDir, 'sdk', 'src', 'main', 'java', 'dev', 'idpass')
  const appSrc = join(appDir, 'app', 'src', 'main', 'java', 'trial')
  for (const dir of [kcDir, importDir, sdkSrc, appSrc]) mkdirSync(dir, {recursive: true, mode: 0o755})
  chmodSync(importDir, 0o755)
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', `/CN=${KC_HOST}`,
    '-addext', `subjectAltName=DNS:${KC_HOST}`, '-keyout', join(kcDir, 'p319.key'), '-out', join(kcDir, 'p319.crt')], {stdio: 'ignore'})
  // Keycloak runs as uid 1000 and keeps the copied owner, so the files must be world readable.
  for (const file of ['p319.key', 'p319.crt']) chmodSync(join(kcDir, file), 0o644)
  copyFileSync(join(kcDir, 'p319.crt'), join(appDir, 'ca.pem'))
  const theme = spawnSync('docker', ['run', '--rm', '--entrypoint', 'test', IMAGE, '-d', '/opt/keycloak/themes/identity'], {stdio: 'ignore'}).status === 0
  writeFileSync(join(importDir, 'id-p319.json'), JSON.stringify(realmFile(users, theme)))
  chmodSync(join(importDir, 'id-p319.json'), 0o644)
  copyFileSync(new URL('../sdk/java/login.java', import.meta.url), join(sdkSrc, 'login.java'))
  writeFileSync(join(appDir, 'sdk', 'pom.xml'), sdkPom)
  copyFileSync(new URL('./id-p319.java', import.meta.url), join(appSrc, 'IdP319.java'))
  writeFileSync(join(appDir, 'app', 'pom.xml'), appPom)

  docker(['network', 'create', network])
  docker(['create', '--name', kc, '--network', network, '--network-alias', KC_HOST, IMAGE, 'start-dev', '--import-realm',
    '--http-enabled=false', '--https-port=8443',
    '--https-certificate-file=/opt/keycloak/conf/p319.crt', '--https-certificate-key-file=/opt/keycloak/conf/p319.key'])
  // Copy single files so the conf folder keeps its own owner and mode.
  for (const file of ['p319.crt', 'p319.key']) docker(['cp', join(kcDir, file), `${kc}:/opt/keycloak/conf/${file}`])
  docker(['cp', `${importDir}/.`, `${kc}:/opt/keycloak/data/import`])
  docker(['start', kc])
  rmSync(importDir, {recursive: true, force: true})

  const env = {
    IDPASS_P319_ISSUER: ISSUER, IDPASS_P319_CLIENT: CLIENT,
    IDPASS_P319_SUBJECTS: JSON.stringify(Object.fromEntries(users.map(u => [u.name, u.id]))),
    IDPASS_P319_ALICE: users[0].password, IDPASS_P319_BOB: users[1].password,
  }
  const m2 = process.env.IDPASS_P319_M2_VOLUME ? ['-v', `${process.env.IDPASS_P319_M2_VOLUME}:/root/.m2`] : []
  const script = [
    'set -e',
    'keytool -importcert -noprompt -alias kc -file /trial/ca.pem -keystore /tmp/trust.p12 -storetype PKCS12 -storepass trialstore >/dev/null',
    'mvn -B -ntp -q -f /trial/sdk/pom.xml install',
    'mvn -B -ntp -q -f /trial/app/pom.xml package',
    // Wait for the realm before the app starts its first login.
    'for i in $(seq 1 120); do curl -sf --cacert /trial/ca.pem "$IDPASS_P319_ISSUER" >/dev/null && break; sleep 2; done',
    'java -Djavax.net.ssl.trustStore=/tmp/trust.p12 -Djavax.net.ssl.trustStorePassword=trialstore -jar /trial/app/target/app.jar',
  ].join('\n')
  // Values travel through the environment, never through command arguments.
  docker(['create', '--name', java, '--network', network, ...m2, ...Object.keys(env).flatMap(name => ['-e', name]),
    MAVEN_IMAGE, 'sh', '-c', script], {env: {...process.env, ...env}})
  docker(['cp', `${appDir}/.`, `${java}:/trial`])
  const out = spawnSync('docker', ['start', '-a', java], {encoding: 'utf8', timeout: 900000})
  const line = out.stdout.split('\n').find(l => l.startsWith('ID-P319 '))
  if (!line) {
    const logs = spawnSync('docker', ['logs', '--tail', '40', kc], {encoding: 'utf8'})
    throw new Error(`Spring trial failed\n${out.stdout.slice(-6000)}\n${out.stderr.slice(-6000)}\n${logs.stdout}${logs.stderr}`)
  }
  report = {...JSON.parse(line.slice('ID-P319 '.length)), image: IMAGE, theme, sdk: SDK_VERSION}
  console.log(`ID-P319 evidence: ${JSON.stringify(report)}`)
})

test.after(() => {
  if (!run) return
  spawnSync('docker', ['rm', '-f', run.java, run.kc], {stdio: 'ignore'})
  spawnSync('docker', ['network', 'rm', run.network], {stdio: 'ignore'})
  rmSync(run.work, {recursive: true, force: true})
})

const skip = !dockerReady && 'Docker is not reachable, real Keycloak not run'

test('ID-P319-A: installed sdk/java keeps the same Keycloak user on the second request', {skip}, () => {
  for (const name of ['alice', 'bob']) {
    const journey = report[name]
    assert.equal(journey.before.status, 302, `${name}: protected page is closed before sign-in`)
    assert.match(journey.before.location, /\/oauth2\/authorization\/idpass$/)
    assert.equal(journey.keycloak, 'returned', `${name}: Keycloak returned to the callback`)
    assert.equal(journey.callback, 302)
    assert.equal(journey.callbackTarget, '/')
    for (const request of ['first', 'second']) {
      assert.equal(journey[request].status, 200, `${name}: ${request} request is signed in`)
      assert.equal(journey[request].sub, report.subjects[name], `${name}: ${request} request has the Keycloak subject`)
      assert.equal(journey[request].name, name)
    }
  }
  assert.equal(report.aliceAfterBob.sub, report.subjects.alice, 'alice keeps her own session after bob signs in')
})

test('ID-P319-B: wrong password stays closed, and an ended session does not open again', {skip}, () => {
  assert.notEqual(report.wrongPassword.keycloak, 'returned', 'wrong password never returns a code')
  assert.equal(report.logout, 302)
  assert.equal(report.logoutTarget, `${ISSUER}/protocol/openid-connect/logout`, 'logout also ends the Keycloak session')
  assert.equal(report.keycloakLogout, 200)
  assert.equal(report.afterLogout.status, 302, 'protected page is closed after logout')
  assert.ok(report.oldCookieRestored)
  assert.equal(report.oldCookie.status, 302, 'the old session cookie no longer opens the page')
  // Spring Boot's error page is protected too, so the refused callback ends as a redirect to login.
  assert.notEqual(report.replayReturnTarget, '/', 'the old Keycloak return link is refused')
  assert.equal(report.afterReplay.status, 302)
  assert.equal(report.reopen, 'login-form', 'Keycloak asks for the password again after logout')
})
