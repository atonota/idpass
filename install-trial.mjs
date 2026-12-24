import {execFile} from 'node:child_process'
import {request} from 'node:https'
import {createHash, randomBytes} from 'node:crypto'
import {chmod, mkdtemp, readFile, rm} from 'node:fs/promises'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {fileURLToPath, pathToFileURL} from 'node:url'
import {promisify} from 'node:util'
import {TrialResources} from './trial-resources.mjs'
import {DockerRuntime} from './trial-runtime.mjs'
export {DockerRuntime}

// ID-P279: a new install tried on real servers. Frappe 16 with the idpass_cloud app and sdk/frappe/login.py,
// and the idpass Keycloak image, run on one internal Docker network. A single-use customer registers,
// verifies the email, is refused while unlinked and then returns to Frappe with a session.
// The report holds versions, step names and outcomes. It never holds passwords, codes, cookies or user numbers.

export const FRAPPE_IMAGE = 'frappe/erpnext:v16.55.0'
const MARIADB_IMAGE = 'mariadb:11.8'
const REDIS_IMAGE = 'redis:7.4-alpine'
const MAIL_IMAGE = 'axllent/mailpit:v1.34.0'
const ID_HOST = 'id.idpass.test'
const SITE_HOST = 'site.idpass.test'
const PORT = 8443
const REALM = 'idpass-local'
export const ISSUER = `https://${ID_HOST}:${PORT}/realms/${REALM}`
const SITE = `https://${SITE_HOST}:${PORT}`
export const CALLBACK = `${SITE}/api/method/idpass_cloud.login.callback`
const CLIENT_ID = 'idpass-frappe-trial'
const NAME = /^[a-z0-9][a-z0-9_.-]{0,62}$/
const IMAGE = /^[a-zA-Z0-9][a-zA-Z0-9_.:/@-]*$/
const BENCH = '/home/frappe/frappe-bench'
// Authlib 1.10 and joserfc, pinned by file hash. Frappe 16 already ships httpx and cryptography.
const WHEELS = {
  'authlib-1.10.0-py3-none-any.whl': '6bd720624b7c8ff9ac2bf31ef88d7e957be6f2f0feccea5062a0aae713abe701',
  'joserfc-1.8.0-py3-none-any.whl': '176b836ac7ed9a46a88629e24076314b475f33a75d0bad7f26146e572eed7c79',
}
const MAX_REDIRECTS = 8

function htmlDecode(text) {
  return text.replace(/&amp;/g, '&').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>')
}

// The form that holds a field with this name, with its action and all named inputs.
function formWith(html, field) {
  for (const match of String(html).matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/gi)) {
    if (!new RegExp(`name=["']${field}["']`, 'i').test(match[2])) continue
    const action = match[1].match(/\baction=["']([^"']+)["']/i)?.[1]
    if (!action) continue
    const inputs = {}
    for (const input of match[2].matchAll(/<input\b([^>]*)>/gi)) {
      const name = input[1].match(/\bname=["']([^"']+)["']/i)?.[1]
      if (name) inputs[name] = htmlDecode(input[1].match(/\bvalue=["']([^"']*)["']/i)?.[1] ?? '')
    }
    return {action: htmlDecode(action), inputs}
  }
  return null
}

function registrationLink(html) {
  const href = String(html).match(/href=["']([^"']*login-actions\/registration[^"']*)["']/i)?.[1]
  return href ? htmlDecode(href) : null
}

// A browser with one cookie store per host. Requests go to the local forward of each host,
// while TLS still checks the trial certificate for the real host name.
export class TrialHttps {
  #ca
  #ports
  #jar = new Map()

  constructor({ca, ports}) {
    this.#ca = ca
    this.#ports = ports
  }

  send(address, {method = 'GET', form, json, headers = {}} = {}) {
    const url = new URL(address)
    const port = this.#ports[url.hostname]
    if (url.protocol !== 'https:' || Number(url.port) !== PORT || !port) return Promise.reject(new Error('Beklenmeyen adres'))
    const jar = this.#jar.get(url.hostname) ?? new Map()
    this.#jar.set(url.hostname, jar)
    const body = form ? new URLSearchParams(form).toString() : json ? JSON.stringify(json) : undefined
    const all = {host: url.host, ...headers}
    if (jar.size) all.cookie = [...jar].map(([k, v]) => `${k}=${v}`).join('; ')
    if (form) all['content-type'] = 'application/x-www-form-urlencoded'
    if (json) all['content-type'] = 'application/json'
    if (body) all['content-length'] = Buffer.byteLength(body)
    return new Promise((resolve, reject) => {
      const req = request({host: '127.0.0.1', port, servername: url.hostname, ca: this.#ca, method,
        path: url.pathname + url.search, headers: all, agent: false, timeout: 60_000}, res => {
        for (const line of res.headers['set-cookie'] ?? []) {
          const [pair, ...attributes] = line.split(';')
          const at = pair.indexOf('=')
          if (at < 1) continue
          const name = pair.slice(0, at).trim()
          const value = pair.slice(at + 1).trim()
          const gone = value === '' || attributes.some(attr => /^\s*max-age=0\s*$/i.test(attr))
          if (gone) jar.delete(name)
          else jar.set(name, value)
        }
        let text = ''
        res.setEncoding('utf8')
        res.on('data', chunk => { text += chunk })
        res.on('end', () => resolve({status: res.statusCode, location: res.headers.location ?? null, text}))
        res.on('error', reject)
      })
      req.on('timeout', () => req.destroy(new Error('Sunucu yanıt vermedi')))
      req.on('error', reject)
      req.end(body)
    })
  }

  // Follows redirects. Stops before the Frappe callback unless `intoCallback` is set.
  async follow(address, {intoCallback = false, ...options} = {}) {
    let response = await this.send(address, options)
    let url = new URL(address)
    for (let hops = 0; hops < MAX_REDIRECTS; hops++) {
      if (response.status < 300 || response.status >= 400 || !response.location) return {...response, url: url.href}
      url = new URL(response.location, url)
      if (!intoCallback && url.href.startsWith(CALLBACK + '?')) return {status: response.status, callback: url.href, url: url.href}
      response = await this.send(url.href)
    }
    throw new Error('Yönlendirme döngüsü')
  }
}

// Fetches the pinned wheels into a private folder and checks every hash.
export async function downloadWheels(folder, {run = promisify(execFile)} = {}) {
  const names = Object.keys(WHEELS)
  const specs = names.map(name => name.split('-').slice(0, 2).join('=='))
  await run('python3', ['-m', 'pip', 'download', '-q', '--no-deps', '--only-binary=:all:', '--python-version', '3.14',
    '--implementation', 'py', '--platform', 'any', '-d', folder, ...specs])
  for (const name of names) {
    const digest = createHash('sha256').update(await readFile(join(folder, name))).digest('hex')
    if (digest !== WHEELS[name]) throw new Error(`Paket özeti uyuşmadı: ${name}`)
  }
  return names
}

// One fresh install: MariaDB, Redis, a mail catcher, a Frappe 16 site and the idpass Keycloak image.
// The network is internal. Only this trial opens local listeners, through the Docker engine socket.
export class LocalInstall {
  #runtime
  #resources
  #sleep
  #workdir
  #secrets = {DB_ROOT: randomBytes(24).toString('hex'), ADMIN_PASSWORD: randomBytes(24).toString('hex'), KC_BOOTSTRAP_ADMIN_PASSWORD: randomBytes(24).toString('hex')}
  #ca
  #folder
  #stops = []
  #browser

  constructor(runtime, {
    keycloakImage = 'idpass-keycloak:trial',
    frappeImage = FRAPPE_IMAGE,
    prefix = 'idpass-p279',
    ports = {id: 18279, site: 18280},
    sleep = ms => new Promise(resolve => setTimeout(resolve, ms)),
    workdir = tmpdir(),
    wheels = downloadWheels,
  } = {}) {
    for (const image of [keycloakImage, frappeImage]) if (typeof image !== 'string' || !IMAGE.test(image)) throw new Error('Geçersiz imaj')
    if (!NAME.test(prefix)) throw new Error('Geçersiz deneme adı')
    this.#runtime = runtime
    this.#resources = new TrialResources(runtime)
    this.#sleep = sleep
    this.#workdir = workdir
    this.wheels = wheels
    this.images = Object.freeze({keycloak: keycloakImage, frappe: frappeImage})
    this.names = Object.freeze({network: `${prefix}-net`, db: `${prefix}-db`, redis: `${prefix}-redis`,
      mail: `${prefix}-mail`, site: `${prefix}-site`, keycloak: `${prefix}-kc`})
    this.ports = Object.freeze({...ports})
  }

  plan() {
    const n = this.names
    const run = (name, ...rest) => ['run', '-d', '--pull=never', '--name', name, '--hostname', name, '--network', n.network, ...rest]
    return {
      network: ['network', 'create', '--internal', n.network],
      db: run(n.db, '-e', 'MARIADB_ROOT_PASSWORD', MARIADB_IMAGE, '--character-set-server=utf8mb4', '--collation-server=utf8mb4_unicode_ci'),
      redis: run(n.redis, REDIS_IMAGE),
      // The realm sends mail to idpass-mail:1025.
      mail: run(n.mail, '--network-alias', 'idpass-mail', MAIL_IMAGE),
      site: run(n.site, '--network-alias', SITE_HOST, '--entrypoint', 'sleep', this.images.frappe, 'infinity'),
      keycloak: run(n.keycloak, '--network-alias', ID_HOST, '-e', 'KC_BOOTSTRAP_ADMIN_USERNAME=trial-admin', '-e', 'KC_BOOTSTRAP_ADMIN_PASSWORD',
        this.images.keycloak, 'start-dev', '--import-realm', '--features=update-email,recovery-codes',
        `--https-port=${PORT}`, '--https-certificate-file=/opt/keycloak/conf/trial-tls.crt',
        '--https-certificate-key-file=/opt/keycloak/conf/trial-tls.key', `--hostname=https://${ID_HOST}:${PORT}`),
    }
  }

  async #site(script, {env = {}} = {}) {
    const flags = Object.keys(env).flatMap(name => ['-e', name])
    const {stdout} = await this.#runtime.exec(['exec', ...flags, '-w', BENCH, this.#resources.container(this.names.site), 'bash', '-c', script], {env})
    return stdout
  }

  async start({timeoutMs = 600_000} = {}) {
    const plan = this.plan()
    // Passwords travel in the child environment, never in the arguments.
    await this.#resources.create(plan.network)
    await this.#resources.create(plan.db, {env: {MARIADB_ROOT_PASSWORD: this.#secrets.DB_ROOT}})
    await this.#resources.create(plan.redis)
    await this.#resources.create(plan.mail)
    this.#folder = await mkdtemp(join(this.#workdir, 'idpass-p279-'))
    const wheels = join(this.#folder, 'wheels')
    const names = await this.wheels(wheels)
    // The folder is 0700. uid 1000 in the container reads the copies.
    await chmod(this.#folder, 0o755)
    await chmod(wheels, 0o755)
    for (const name of names) await chmod(join(wheels, name), 0o644)
    const app = fileURLToPath(new URL('./control', import.meta.url))
    const login = fileURLToPath(new URL('./sdk/frappe/login.py', import.meta.url))
    await this.#resources.create(plan.site, {beforeStart: async id => {
      await this.#runtime.exec(['cp', app, `${id}:/tmp/idpass_cloud`])
      await this.#runtime.exec(['cp', login, `${id}:/tmp/idpass_login.py`])
      await this.#runtime.exec(['cp', wheels, `${id}:/tmp/idpass-wheels`])
    }})
    const n = this.names
    // The engine keeps the host file modes. A strict umask leaves the copies unreadable for uid 1000.
    await this.#runtime.exec(['exec', '-u', '0', this.#resources.container(n.site), 'chmod', '-R', 'a+rX',
      '/tmp/idpass_cloud', '/tmp/idpass_login.py', '/tmp/idpass-wheels'])
    await this.#site(`set -e
mkdir -p -m 700 /home/frappe/tls && cd /home/frappe/tls
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=idpass-p279-ca -keyout ca.key -out ca.crt \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj /CN=idpass-p279 -keyout tls.key -out tls.csr 2>/dev/null
printf 'subjectAltName=DNS:${ID_HOST},DNS:${SITE_HOST}\\nextendedKeyUsage=serverAuth\\n' > ext
openssl x509 -req -in tls.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 1 -extfile ext -out tls.crt 2>/dev/null
rm ca.key tls.csr ext
cd ${BENCH}
cat /home/frappe/tls/ca.crt >> "$(env/bin/python -c 'import certifi;print(certifi.where())')"
env/bin/pip install -q --no-index --no-deps /tmp/idpass-wheels/*.whl
# The ERPNext image keeps the built bundles outside its empty sites volume.
if [ ! -e sites/assets ]; then ln -s ../assets sites/assets; fi
test -s sites/assets/assets.json
cp -r /tmp/idpass_cloud apps/idpass_cloud
cp /tmp/idpass_login.py apps/idpass_cloud/idpass_cloud/login.py
echo ${BENCH}/apps/idpass_cloud > "$(env/bin/python -c 'import sysconfig;print(sysconfig.get_paths()["purelib"])')/idpass_cloud.pth"
printf '\\nidpass_cloud\\n' >> sites/apps.txt
bench set-config -g db_host ${n.db}
for key in redis_cache redis_queue redis_socketio; do bench set-config -g $key redis://${n.redis}:6379; done`)
    // Hand the certificate to Keycloak. Only the CA certificate stays in memory.
    for (const file of ['ca.crt', 'tls.crt', 'tls.key']) {
      await this.#runtime.exec(['cp', `${this.#resources.container(n.site)}:/home/frappe/tls/${file}`, join(this.#folder, file)])
      await chmod(join(this.#folder, file), 0o644)
    }
    this.#ca = await readFile(join(this.#folder, 'ca.crt'))
    await this.#resources.create(plan.keycloak, {
      env: {KC_BOOTSTRAP_ADMIN_PASSWORD: this.#secrets.KC_BOOTSTRAP_ADMIN_PASSWORD},
      beforeStart: async id => {
        await this.#runtime.exec(['cp', join(this.#folder, 'tls.crt'), `${id}:/opt/keycloak/conf/trial-tls.crt`])
        await this.#runtime.exec(['cp', join(this.#folder, 'tls.key'), `${id}:/opt/keycloak/conf/trial-tls.key`])
      },
    })
    await rm(this.#folder, {recursive: true, force: true})
    this.#folder = undefined
    const env = {DB_ROOT: this.#secrets.DB_ROOT, ADMIN_PASSWORD: this.#secrets.ADMIN_PASSWORD}
    await this.#site(`set -e
for i in $(seq 90); do (echo > /dev/tcp/${n.db}/3306) 2>/dev/null && break; sleep 2; done
bench new-site ${SITE_HOST} --db-host ${n.db} --db-root-username root --db-root-password "$DB_ROOT" \
  --admin-password "$ADMIN_PASSWORD" --mariadb-user-host-login-scope=% --install-app idpass_cloud >/dev/null
bench use ${SITE_HOST}`, {env})
    await this.#runtime.exec(['exec', '-d', '-w', `${BENCH}/sites`, this.#resources.container(n.site), 'bash', '-c',
      `exec ../env/bin/gunicorn -b 0.0.0.0:${PORT} --certfile /home/frappe/tls/tls.crt --keyfile /home/frappe/tls/tls.key --pid /tmp/gunicorn.pid -w 2 -t 120 frappe.app:application >/tmp/gunicorn.log 2>&1`])
    this.#stops.push(await this.#runtime.forwardKeycloak(this.#resources.container(n.keycloak), this.ports.id, {target: PORT}))
    this.#stops.push(await this.#runtime.forwardKeycloak(this.#resources.container(n.site), this.ports.site, {target: PORT}))
    this.#browser = null
    const deadline = Date.now() + timeoutMs
    const probe = this.browser()
    for (const [url, check] of [[`${ISSUER}/.well-known/openid-configuration`, r => JSON.parse(r.text).issuer === ISSUER],
      [`${SITE}/api/method/ping`, r => JSON.parse(r.text).message === 'pong']]) {
      for (;;) {
        try {
          const response = await probe.send(url)
          if (response.status === 200 && check(response)) break
        } catch {}
        if (Date.now() > deadline) throw new Error('Sunucu hazır olmadı')
        await this.#sleep(2000)
      }
    }
  }

  // A new browser with an empty cookie store.
  browser() {
    if (!this.#ca) throw new Error('Sunucular açık değil')
    return new TrialHttps({ca: this.#ca, ports: {[ID_HOST]: this.ports.id, [SITE_HOST]: this.ports.site}})
  }

  async #admin(path, {method = 'GET', json} = {}) {
    this.#browser ??= this.browser()
    const token = await this.#browser.send(`https://${ID_HOST}:${PORT}/realms/master/protocol/openid-connect/token`, {method: 'POST',
      form: {grant_type: 'password', client_id: 'admin-cli', username: 'trial-admin', password: this.#secrets.KC_BOOTSTRAP_ADMIN_PASSWORD}})
    if (token.status !== 200) throw new Error('Yönetici girişi olmadı')
    const response = await this.#browser.send(`https://${ID_HOST}:${PORT}/admin${path}`, {method, json,
      headers: {authorization: `Bearer ${JSON.parse(token.text).access_token}`}})
    if (response.status >= 300) throw new Error(`Yönetim isteği olmadı, kod ${response.status}`)
    return response.text ? JSON.parse(response.text) : null
  }

  // Versions read from the running servers: Keycloak's server info and the site's installed Frappe.
  async versions() {
    const info = await this.#admin('/serverinfo')
    const out = await this.#site(`bench --site ${SITE_HOST} execute frappe.utils.change_log.get_versions`)
    const versions = JSON.parse(out.trim().split('\n').at(-1))
    return {keycloak: info?.systemInfo?.version ?? null, frappe: versions?.frappe?.version ?? null,
      app: versions?.idpass_cloud?.version ?? null}
  }

  // One public client for the Frappe site: code flow with PKCE, only the callback as return address.
  async registerClient() {
    await this.#admin(`/realms/${REALM}/clients`, {method: 'POST', json: {
      clientId: CLIENT_ID, protocol: 'openid-connect', publicClient: true, standardFlowEnabled: true,
      implicitFlowEnabled: false, directAccessGrantsEnabled: false, redirectUris: [CALLBACK], webOrigins: [],
      attributes: {'pkce.code.challenge.method': 'S256'},
    }})
    const [client] = await this.#admin(`/realms/${REALM}/clients?clientId=${CLIENT_ID}`)
    return Boolean(client?.publicClient && client.redirectUris?.length === 1 && client.redirectUris[0] === CALLBACK)
  }

  // site_config.idpass with the server-owned issuer and subject list.
  async configure(users = {}) {
    const value = JSON.stringify({issuer: ISSUER, client_id: CLIENT_ID, redirect_uri: CALLBACK, users})
    await this.#site(`bench --site ${SITE_HOST} set-config idpass "$IDPASS" --parse >/dev/null`, {env: {IDPASS: value}})
    // Frappe workers keep the site config for 60 seconds. Reload them, as `bench restart` would.
    await this.#site('test ! -f /tmp/gunicorn.pid || kill -HUP "$(cat /tmp/gunicorn.pid)"')
    await this.#sleep(4000)
  }

  // The verification link Keycloak mailed to the customer, read from the trial mail catcher.
  async verificationLink(email) {
    const script = `import json,sys,urllib.parse,urllib.request
base='http://idpass-mail:8025/api/v1/'
found=json.load(urllib.request.urlopen(base+'search?query='+urllib.parse.quote('to:"'+sys.argv[1]+'"')))
print(json.load(urllib.request.urlopen(base+'message/'+found['messages'][0]['ID']))['Text'])`
    for (let i = 0; i < 30; i++) {
      try {
        const text = await this.#site(`env/bin/python -c "$SCRIPT" "$EMAIL"`, {env: {SCRIPT: script, EMAIL: email}})
        const link = text.match(/https:\/\/[^\s"'<>]*login-actions\/action-token\?[^\s"'<>]+/)?.[0]
        if (link) return link
      } catch {}
      await this.#sleep(1000)
    }
    return null
  }

  async subject(email) {
    const [user] = await this.#admin(`/realms/${REALM}/users?exact=true&email=${encodeURIComponent(email)}`)
    return user?.emailVerified ? user.id : null
  }

  // A Frappe website user for the customer. Frappe holds no password for it.
  async createUser(email) {
    const doc = JSON.stringify({doc: {doctype: 'User', email, first_name: 'Deneme', user_type: 'Website User', send_welcome_email: 0, enabled: 1}})
    await this.#site(`bench --site ${SITE_HOST} execute frappe.client.insert --kwargs "$DOC" >/dev/null`, {env: {DOC: doc}})
  }

  // Removes only what this trial created, including the temporary folder.
  async remove() {
    try {
      for (const stop of this.#stops.splice(0)) await stop().catch(() => {})
      await this.#resources.remove()
    } finally {
      if (this.#folder) await rm(this.#folder, {recursive: true, force: true})
      this.#folder = undefined
      this.#ca = undefined
    }
  }
}

// Runs the install trial and writes one report. Any missing step or missing server means no pass.
export class InstallTrial {
  #servers

  constructor(servers) { this.#servers = servers }

  async run() {
    const steps = []
    const versions = {keycloak: null, frappe: null, app: null}
    const report = reason => {
      const ok = !reason && steps.length === 7 && steps.every(step => step.ok)
      return Object.freeze({ok, ...(ok ? {} : {reason: reason ?? 'step-failed'}),
        environment: {network: 'internal', images: this.#servers.images ?? null, issuer: ISSUER, site: SITE},
        servers: {...versions}, steps})
    }
    const step = (name, expected, observed, ok) => { steps.push({name, expected, observed, ok: Boolean(ok)}); return Boolean(ok) }
    try {
      await this.#servers.start()
    } catch (error) {
      step('servers', 'Keycloak ve Frappe yanıt verir', `Sunucu açılamadı: ${String(error?.message ?? error).slice(0, 200)}`, false)
      await this.#servers.remove().catch(() => {})
      return report('servers-missing')
    }
    let reason
    try {
      Object.assign(versions, await this.#servers.versions())
      if (!step('servers', 'Keycloak ve Frappe yanıt verir ve sürümünü bildirir',
        `Keycloak ${versions.keycloak ?? 'yok'}, Frappe ${versions.frappe ?? 'yok'}, idpass_cloud ${versions.app ?? 'yok'}`,
        versions.keycloak && versions.frappe && versions.app)) return report('servers-missing')

      const clientOk = await this.#servers.registerClient()
      await this.#servers.configure({})
      if (!step('client', 'Frappe için açık istemci yalnız dönüş adresini kabul eder', clientOk ? 'İstemci açıldı' : 'İstemci yanlış', clientOk)) return report()

      const browser = this.#servers.browser()
      const email = `musteri-${randomBytes(6).toString('hex')}@idpass.test`
      const password = randomBytes(18).toString('base64url') + 'aA1!'
      const login = await browser.follow(`${SITE}/api/method/idpass_cloud.login.start`)
      const link = login.status === 200 && login.url.startsWith(ISSUER) ? registrationLink(login.text) : null
      const page = link ? await browser.follow(new URL(link, login.url).href) : null
      const form = page?.status === 200 ? formWith(page.text, 'firstName') : null
      let registered = null
      if (form) {
        const fields = {...form.inputs, email, firstName: 'Deneme', lastName: 'Müşteri'}
        if ('username' in form.inputs) fields.username = email
        // The realm decides whether registration asks for a password. Only Keycloak receives it.
        if ('password' in form.inputs) Object.assign(fields, {password, 'password-confirm': password})
        registered = await browser.follow(new URL(form.action, page.url).href, {method: 'POST', form: fields})
      }
      const waiting = registered?.status === 200 && !registered.callback && registered.url.includes('execution=VERIFY_EMAIL')
      if (!step('register', 'Frappe girişinden Keycloak kayıt formu açılır ve kayıt e-posta onayı bekler',
        waiting ? 'Kayıt alındı, onay bekleniyor' : 'Kayıt tamamlanmadı', waiting)) return report()

      const mailed = await this.#servers.verificationLink(email)
      let verified = mailed ? await browser.follow(mailed) : null
      const proceed = verified?.status === 200 ? verified.text.match(/href=["']([^"']*login-actions\/action-token[^"']*)["']/i)?.[1] : null
      if (proceed) verified = await browser.follow(new URL(htmlDecode(proceed), verified.url).href)
      // A registration without a password ends with Keycloak's own new password form.
      const update = verified?.status === 200 ? formWith(verified.text, 'password-new') : null
      if (update) {
        verified = await browser.follow(new URL(update.action, verified.url).href, {method: 'POST',
          form: {...update.inputs, 'password-new': password, 'password-confirm': password}})
      }
      const callback = verified?.callback ?? null
      if (!step('verify-email', 'E-postadaki bağlantı hesabı onaylar, Keycloak parolayı alır ve Frappe dönüşüne yönlendirir',
        callback ? 'Frappe dönüş adresine yönlendirdi' : 'Dönüş adresine gelinmedi', callback)) return report()

      const refused = await browser.follow(callback, {intoCallback: true})
      const guest = JSON.parse((await browser.send(`${SITE}/api/method/frappe.auth.get_logged_user`)).text || '{}').message
      const isRefused = refused.status >= 400 && guest !== email
      if (!step('unlinked-return', 'Frappe\'de bağlı olmayan hesap oturum açmaz',
        isRefused ? `Frappe ${refused.status} ile reddetti` : 'Bağlı olmayan hesap oturum açtı', isRefused)) return report()

      const subject = await this.#servers.subject(email)
      if (subject) {
        await this.#servers.createUser(email)
        await this.#servers.configure({[ISSUER]: {[subject]: email}})
      }
      // The Keycloak session is still open, so the customer returns without a password form.
      const again = subject ? await browser.follow(`${SITE}/api/method/idpass_cloud.login.start`) : null
      const back = again?.callback ? await browser.send(again.callback) : null
      const who = back ? JSON.parse((await browser.send(`${SITE}/api/method/frappe.auth.get_logged_user`)).text || '{}').message : null
      const returned = back?.status === 302 && back.location === '/app' && who === email
      step('return', 'Onaylı müşteri parola sorulmadan Frappe\'ye oturumla döner',
        returned ? 'Frappe oturumu müşteriye açıldı' : 'Frappe oturumu açılmadı', returned)
      if (returned) {
        const panel = await browser.send(`${SITE}/idpass-apps`)
        const visible = panel.status === 200 && panel.text.includes('<main class="idpass-apps"')
          && !panel.text.includes('class="ia-error" role="alert"')
        step('panel', 'Müşteri uygulama panelini açabilir',
          visible ? 'Uygulama paneli açıldı' : 'Uygulama paneli açılamadı', visible)
      }
    } catch (error) {
      reason = 'step-failed'
      steps.push({name: 'error', expected: 'Adım hatasız biter', observed: String(error?.message ?? error).slice(0, 200), ok: false})
    } finally {
      await this.#servers.remove().catch(() => {})
    }
    return report(reason)
  }
}

// The release report in plain words: environment, both server versions and each step.
export function formatReport(report) {
  const lines = [
    'idpass yeni kurulum denemesi (ID-P279)',
    `Ortam: yalıtılmış iç Docker ağı. Keycloak imajı ${report.environment.images?.keycloak ?? 'yok'}. Frappe imajı ${report.environment.images?.frappe ?? 'yok'}.`,
    `Keycloak sürümü: ${report.servers.keycloak ?? 'yok'}`,
    `Frappe sürümü: ${report.servers.frappe ?? 'yok'}`,
    `idpass_cloud sürümü: ${report.servers.app ?? 'yok'}`,
    ...report.steps.map((step, i) => `${i + 1}. ${step.name}: ${step.ok ? 'geçti' : 'geçmedi'}. Beklenen: ${step.expected}. Gözlenen: ${step.observed}.`),
    `Sonuç: ${report.ok ? 'GEÇTİ' : 'GEÇMEDİ'}`,
  ]
  return lines.join('\n')
}

// node install-trial.mjs [keycloak-image]: runs the trial on local Docker and prints the report.
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const servers = new LocalInstall(new DockerRuntime(), {keycloakImage: process.argv[2]})
  const report = await new InstallTrial(servers).run()
  console.log(formatReport(report))
  console.log(JSON.stringify(report))
  process.exitCode = report.ok ? 0 : 1
}
