import {test} from 'node:test'
import assert from 'node:assert/strict'
import {execFileSync} from 'node:child_process'
import {mkdtempSync, writeFileSync, mkdirSync, rmSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {fileURLToPath} from 'node:url'

test('ID-162: paketi temiz projede kur, giriş başlat ve uyumsuz ana sürümü reddet', t => {
  const root = fileURLToPath(new URL('../', import.meta.url))
  const temp = mkdtempSync(join(tmpdir(), 'idpass-sdk-'))
  t.after(() => rmSync(temp, {recursive:true, force:true}))
  function npm(cwd, ...args) {
    return execFileSync('npm', [...args, '--offline', '--ignore-scripts', '--no-audit', '--no-fund'],
      {cwd, encoding:'utf8', stdio:'pipe'})
  }
  const [pack] = JSON.parse(npm(root, 'pack', '--pack-destination', temp, '--json'))
  const files = pack.files.map(item => item.path)
  const adapters = {
    react: 'ReactLogin',
    vue: 'VueLogin',
    nextjs: 'createNextLogin',
    reactnative: 'ReactNativeLogin',
    capacitor: 'CapacitorLogin',
  }
  const entries = Object.keys(adapters).map(name => 'sdk/' + name + '/login.mjs')
  entries.push('keys.d.mts', 'sdk/typescript/login.ts')
  assert.ok(files.every(f => entries.includes(f) || /^(?:package\.json|LICENSE|README\.md|(?:(?:sdk|cloud|account|oidc)\/)?[\w-]+\.mjs)$/.test(f)), 'Unexpected files in SDK')
  for (const entry of entries) assert.ok(files.includes(entry), 'Missing SDK entry: ' + entry)
  for (const major of [26, 27]) {
    const dir = join(temp, String(major))
    const peer = join(dir, 'peer')
    mkdirSync(peer, {recursive:true})
    // Local packages exercise npm peer resolution without fetching anything in CI.
    writeFileSync(join(peer,'package.json'), JSON.stringify({name:'keycloak-js',version:major+'.0.0'}))
    const [adapter] = JSON.parse(npm(peer,'pack','--pack-destination',dir,'--json'))
    writeFileSync(join(dir,'package.json'), JSON.stringify({name:'consumer',private:true,dependencies:{
      'keycloak-js':'file:./'+adapter.filename, '@atonota/idpass':'file:../'+pack.filename
    }}))
    const install = () => npm(dir, 'install', '--strict-peer-deps')
    if (major === 27) {
      assert.throws(install, error => /ERESOLVE/.test(error.stderr) && /keycloak-js/.test(error.stderr))
      continue
    }
    install()
    const script = `
      import {Idpass} from '@atonota/idpass'
      import assert from 'node:assert/strict'
      assert.ok(import.meta.resolve('@atonota/idpass/sdk/typescript/login').endsWith('/sdk/typescript/login.ts'))
      for (const [name, symbol] of Object.entries(${JSON.stringify(adapters)})) {
        const entry = '@atonota/idpass/sdk/' + name + '/login'
        const adapter = await import(entry)
        assert.equal(typeof adapter[symbol], 'function', entry + ' does not export ' + symbol)
      }
      let started = false
      const url = 'https://app.example/cb'
      const client = new Idpass({
        init: options => { assert.equal(options.pkceMethod, 'S256'); return false },
        login: options => { assert.equal(options.redirectUri, url); started = true }
      }, {returnTo:url})
      await client.login()
      assert.ok(started)
    `
    execFileSync(process.execPath, ['--input-type=module','-e',script],{cwd:dir})
  }
})
