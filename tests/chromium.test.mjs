// A Chromium that does not open or does not answer must end the test with an error, not keep the run alive.
import assert from 'node:assert/strict'
import {chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {test} from 'node:test'
import {fileURLToPath} from 'node:url'
import {openChromium} from './chromium.mjs'

const work = mkdtempSync(join(tmpdir(), 'idpass-chromium-'))
test.after(() => rmSync(work, {recursive: true, force: true}))

function fakeChromium(name, body) {
  const binary = join(work, name)
  writeFileSync(binary, `#!${process.execPath}\nrequire('node:fs').writeFileSync(${JSON.stringify(binary + '.pid')}, String(process.pid))\n${body}\nsetInterval(() => {}, 1000)\n`)
  chmodSync(binary, 0o755)
  const profile = join(work, name + '-profile')
  mkdirSync(profile)
  const alive = () => { try { process.kill(Number(readFileSync(binary + '.pid', 'utf8')), 0); return true } catch { return false } }
  return {binary, profile, alive}
}

test('a Chromium that never opens is ended', {timeout: 20_000}, async () => {
  const {binary, profile, alive} = fakeChromium('sessiz', '')
  await assert.rejects(openChromium({binary, profile, limitMs: 1500}), /1.5 saniyede açılmadı/)
  assert.equal(alive(), false)
  assert.equal(existsSync(profile), false)
})

test('a missing Chromium gives the same error', {timeout: 20_000}, async () => {
  await assert.rejects(openChromium({binary: join(work, 'yok'), profile: join(work, 'yok-profile'), limitMs: 300}), /açılmadı/)
})

test('a Chromium that does not take the connection is ended', {timeout: 20_000}, async () => {
  const {binary, profile, alive} = fakeChromium('kapali', `const dir = process.argv.find(arg => arg.startsWith('--user-data-dir=')).slice(16)
require('node:fs').writeFileSync(dir + '/DevToolsActivePort', '1\\n/devtools/browser/x')`)
  await assert.rejects(openChromium({binary, profile, limitMs: 5000}), /bağlantısı açılmadı/)
  assert.equal(alive(), false)
})

test('no browser test starts Chromium on its own', () => {
  const folder = fileURLToPath(new URL('.', import.meta.url))
  // id-p303 loads a browser extension through a pipe and has its own time limit.
  const own = readdirSync(folder).filter(name => name.endsWith('.test.mjs') && name !== 'chromium.test.mjs' &&
    readFileSync(join(folder, name), 'utf8').includes('--remote-debugging-'))
  assert.deepEqual(own, ['id-p303.test.mjs'])
})
